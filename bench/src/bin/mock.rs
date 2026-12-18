// Mock provider: HTTPS (rustls), HTTP/1.1 keep-alive, streams OpenRouter-like SSE chunks at a fixed rate.
// Usage: mock <port> <chunks> <interval_ms> <cert.pem> <key.pem> [bind-address] [model] [input] [output] [status]
// A status other than 200 answers every request with that status and a short JSON error.
// Port 0: serves the listening socket on stdin, which the caller bound, so no other process can take
// its port before the mock runs; the bind address is then unused.
// The endpoint matrix additionally passes its zero-based index and exact base path. This mode
// accepts only that mock's two synthetic Bearer values and records which one reached it.
use std::{os::fd::AsFd, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{rustls, TlsAcceptor};

const EVENT: &str = r#"data: {"id":"gen-1761700000-AbCdEfGhIjKlMnOpQrSt","provider":"Fireworks","model":"deepseek/deepseek-chat-v3.1","object":"chat.completion.chunk","created":1761700000,"choices":[{"index":0,"delta":{"role":"assistant","content":" token"},"finish_reason":null,"native_finish_reason":null,"logprobs":null}]}"#;
const USAGE: &str = r#"data: {"id":"gen-1761700000-AbCdEfGhIjKlMnOpQrSt","provider":"Fireworks","model":"deepseek/deepseek-chat-v3.1","object":"chat.completion.chunk","created":1761700000,"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":"stop","native_finish_reason":"stop","logprobs":null}],"usage":{"prompt_tokens":812,"completion_tokens":500,"total_tokens":1312,"cost":0.0012,"prompt_tokens_details":{"cached_tokens":0},"completion_tokens_details":{"reasoning_tokens":0}}}"#;

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let model = a
        .get(7)
        .map(String::as_str)
        .unwrap_or("deepseek/deepseek-chat-v3.1");
    let input: u64 = a.get(8).map(|v| v.parse().unwrap()).unwrap_or(812);
    let output: u64 = a.get(9).map(|v| v.parse().unwrap()).unwrap_or(500);
    let status: u16 = a.get(10).map(|v| v.parse().unwrap()).unwrap_or(200);
    let matrix = a.get(11).map(|index| {
        let index = index.parse::<usize>().unwrap();
        let base = a[12].clone();
        Arc::new((index, base, model.to_owned()))
    });
    let port: u16 = a[1].parse().unwrap();
    let chunks: usize = a[2].parse().unwrap();
    let interval_ms: u64 = a[3].parse().unwrap();
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(
        std::fs::File::open(&a[4]).unwrap(),
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        std::fs::File::open(&a[5]).unwrap(),
    ))
    .unwrap()
    .unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    // The default preserves the host-only bench. Container tests opt into their
    // private Compose network explicitly; this is never a release provider.
    let bind = a.get(6).map(String::as_str).unwrap_or("127.0.0.1");
    let listener = if port == 0 {
        let socket =
            std::net::TcpListener::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
        socket.set_nonblocking(true).unwrap();
        TcpListener::from_std(socket).unwrap()
    } else {
        TcpListener::bind((bind, port)).await.unwrap()
    };
    let event = format!(
        "{}\n\n",
        EVENT.replace("deepseek/deepseek-chat-v3.1", model)
    );
    let event_frame: Arc<Vec<u8>> =
        Arc::new(format!("{:x}\r\n{}\r\n", event.len(), event).into_bytes());
    let usage = USAGE
        .replace("deepseek/deepseek-chat-v3.1", model)
        .replace(
            "\"prompt_tokens\":812",
            &format!("\"prompt_tokens\":{input}"),
        )
        .replace(
            "\"completion_tokens\":500",
            &format!("\"completion_tokens\":{output}"),
        )
        .replace(
            "\"total_tokens\":1312",
            &format!("\"total_tokens\":{}", input + output),
        );
    let tail = format!("{usage}\n\ndata: [DONE]\n\n");
    let nonstream =
        serde_json::json!({"id":"dummy-generation","model":model,"object":"chat.completion",
        "choices":[{"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":input,"completion_tokens":output,"cost":0.0012}})
        .to_string();
    let nonstream = Arc::new(nonstream);
    let model_list = Arc::new(
        serde_json::json!({"object":"list","data":[{"id":model,"object":"model"}]}).to_string(),
    );
    let tail_frame: Arc<Vec<u8>> =
        Arc::new(format!("{:x}\r\n{}\r\n0\r\n\r\n", tail.len(), tail).into_bytes());
    let fixture_delta = "{\"event\":\"delta\",\"text\":\"token\"}\n";
    let fixture_event: Arc<Vec<u8>> =
        Arc::new(format!("{:x}\r\n{fixture_delta}\r\n", fixture_delta.len()).into_bytes());
    let fixture_done = "{\"event\":\"completed\",\"id\":\"fixture-generation\",\"model\":\"provider/model\",\"usage\":{\"input\":5,\"output\":7}}\n";
    let fixture_tail: Arc<Vec<u8>> =
        Arc::new(format!("{:x}\r\n{fixture_done}\r\n0\r\n\r\n", fixture_done.len()).into_bytes());
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        tcp.set_nodelay(true).ok();
        let (acceptor, ev, tl) = (acceptor.clone(), event_frame.clone(), tail_frame.clone());
        let (fixture_ev, fixture_tl) = (fixture_event.clone(), fixture_tail.clone());
        let (nonstream, model_list) = (nonstream.clone(), model_list.clone());
        let matrix = matrix.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut buf: Vec<u8> = Vec::with_capacity(8192);
            let mut tmp = [0u8; 8192];
            loop {
                let (head_end, clen) = loop {
                    if let Some(pos) = find(&buf, b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        let clen = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        break (pos + 4, clen);
                    }
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                while buf.len() < head_end + clen {
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let fixture = buf[..head_end].starts_with(b"POST /fixture/ndjson ");
                let body =
                    serde_json::from_slice::<serde_json::Value>(&buf[head_end..head_end + clen])
                        .ok();
                let streaming = body
                    .as_ref()
                    .and_then(|value| value["stream"].as_bool())
                    .unwrap_or(false);
                // The model discovery of the shared adapter (technical
                // section 10.9) lists the one model of the mock.
                let models = buf.starts_with(b"GET ")
                    && find(&buf[..head_end], b"/models HTTP/1.1\r\n").is_some();
                if let Some(matrix) = &matrix {
                    let (index, base, model) = matrix.as_ref();
                    let header = String::from_utf8_lossy(&buf[..head_end]);
                    let mut lines = header.lines();
                    let route = lines.next().unwrap_or_default();
                    let auth =
                        lines
                            .filter_map(|line| line.split_once(':'))
                            .find_map(|(name, value)| {
                                name.eq_ignore_ascii_case("authorization")
                                    .then_some(value.trim())
                            });
                    let generation = (0..=1).find(|generation| {
                        auth == Some(format!("Bearer LOCAL_MATRIX_{index}_{generation}").as_str())
                    });
                    let exact = if models {
                        route == format!("GET {base}/models HTTP/1.1")
                    } else {
                        route == format!("POST {base}/chat/completions HTTP/1.1")
                            && body.as_ref().and_then(|body| body["model"].as_str())
                                == Some(model.as_str())
                    };
                    let Some(generation) = generation.filter(|_| exact) else {
                        let _ = tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        return;
                    };
                    let kind = if models { "models" } else { "inference" };
                    println!("matrix {kind} {generation}");
                }
                buf.drain(..head_end + clen);
                if models {
                    let body = model_list.as_str();
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", body.len());
                    if tls.write_all(head.as_bytes()).await.is_err()
                        || tls.write_all(body.as_bytes()).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        return;
                    }
                    continue;
                }
                if status != 200 {
                    let body = r#"{"error":{"message":"mock status"}}"#;
                    let head = format!("HTTP/1.1 {status} Mock\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", body.len());
                    if tls.write_all(head.as_bytes()).await.is_err()
                        || tls.write_all(body.as_bytes()).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        return;
                    }
                    continue;
                }
                if !fixture && !streaming {
                    let content_type = "application/json";
                    let body = nonstream.as_str();
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\r\n", body.len());
                    if tls.write_all(head.as_bytes()).await.is_err()
                        || tls.write_all(body.as_bytes()).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        return;
                    }
                    continue;
                }
                // Both existing protocols use the same paced 100-events/s
                // provider schedule; only wire framing and terminal differ.
                let (content_type, event, tail) = if fixture {
                    ("application/x-ndjson", &fixture_ev, &fixture_tl)
                } else {
                    ("text/event-stream", &ev, &tl)
                };
                if tls
                    .write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ntransfer-encoding: chunked\r\n\r\n").as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
                let mut tick = tokio::time::interval(Duration::from_millis(interval_ms));
                for _ in 0..chunks {
                    tick.tick().await;
                    if tls.write_all(event).await.is_err() || tls.flush().await.is_err() {
                        return;
                    }
                }
                if tls.write_all(tail).await.is_err() || tls.flush().await.is_err() {
                    return;
                }
            }
        });
    }
}

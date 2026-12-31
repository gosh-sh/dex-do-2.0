//! Technical section 17: the parser reads 16 MiB of an answer that is no stream.

use super::*;

const LIMIT: usize = 16 * 1024 * 1024;
const PART: usize = 1024 * 1024;

/// One valid answer of `size` bytes in parts. Each part waits for `gate`, which opens when the seller
/// has half of the part before it: the miner keeps the last bytes, in which the key could begin, until
/// more bytes come. So the delivery buffer never fills.
fn answer(size: usize, gate: &'static str) -> Vec<Step> {
    let mut body = br#"{"id":"gen-large","model":"vendor/alpha","choices":[{"index":0,"message":{"role":"assistant","content":""#.to_vec();
    let end = br#""},"finish_reason":"stop"}],"usage":{"prompt_tokens":6,"completion_tokens":3}}"#;
    body.resize(size - end.len(), b'x');
    body.extend_from_slice(end);
    let mut script = vec![Step::Head(200, "application/json")];
    for part in body.chunks(PART) {
        script.extend([Step::Wait(gate), Step::Bytes(part.to_vec())]);
    }
    script
}

/// A larger answer reaches the seller program whole and is not certified: its certificate carries no
/// tokens. The answer of exactly 16 MiB is invoiced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_above_16_mib_is_passed_on_whole_and_never_invoiced() {
    let stand = stand(1, |_| {
        json!({GROQ:{"plugin":"openai-chat-completions", "origins":{"api":"https://api.groq.com"},
            "params":{"base_path":"/openai/v1"},
            "max_concurrent":4, "data_policy":"unspecified",
            "models":{"alpha-model":{"provider_model":"vendor/alpha", "reported":["vendor/alpha"]}}}})
    })
    .await;
    let credential = json!({"base_url":GROQ, "api_key":"synthetic-working-key"}).to_string();
    stand.activate(GROQ, 1, credential.as_bytes()).await;
    let provider = &stand.providers[0];
    // Behind the last size the provider still sends a megabyte after the parser stopped.
    let sizes = [
        ("at_bound", LIMIT),
        ("above_bound", LIMIT + 1),
        ("far_above", LIMIT + 2 * PART),
    ];
    for (index, (name, size)) in sizes.into_iter().enumerate() {
        let script = answer(size, name);
        provider.script(name, script.clone());
        // The first part of the answer.
        provider.release(name);
        let body = json!({"messages":[], "script":name});
        let context = [0xa0 + index as u8; 32];
        let response = stand
            .infer(0, GROQ, "alpha-model", context, false, body)
            .await;
        assert_eq!(response.status(), 200, "{name}");
        let id = request_id(&response);
        let delivered = bounded(async {
            let mut body = response.bytes_stream();
            let (mut bytes, mut opened) = (vec![], PART);
            while let Some(chunk) = body.next().await {
                bytes.extend_from_slice(&chunk.unwrap());
                while bytes.len() + PART / 2 >= opened {
                    provider.release(name);
                    opened += PART;
                }
            }
            bytes
        })
        .await;
        assert_eq!(delivered.len(), size, "{name}");
        assert!(delivered == wire(&script), "{name}");
        let receipt = stand.receipt(0, &id).await;
        assert_eq!(receipt["complete"], true, "{name}: {receipt}");
        if size == LIMIT {
            assert_eq!(receipt["certified"], true, "{receipt}");
            let certificate = request_certificate(&receipt["certificate"], stand.sign);
            assert_eq!(
                (certificate.status, certificate.input, certificate.output),
                (1, 6, 3)
            );
        } else {
            let certificate = failure(&receipt, stand.sign);
            assert_eq!(certificate.context, context, "{certificate:?}");
        }
    }
}

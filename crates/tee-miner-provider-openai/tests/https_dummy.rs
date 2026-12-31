//! Real adapter transport against a loopback-only HTTPS dummy, never a provider.
mod support;

use futures_util::StreamExt;
use serde_json::{json, Value};
use std::time::Duration;
use support::{activated, answer};
use tee_miner_provider_api::*;
use tee_miner_provider_openai::OpenAiCompatible;

#[derive(Default)]
struct Events {
    content: usize,
    ended: usize,
}
impl Progress for Events {
    fn content(&mut self) {
        self.content += 1;
    }
    fn provider_error(&mut self, _: ProviderError) {
        panic!("dummy returned provider error");
    }
    fn terminated(&mut self) {
        self.ended += 1;
    }
}

/// Technical sections 10.9 and 11.3: discovery, `prepare`, the HTTPS client
/// and the parser of the shared adapter, exercised together.
#[tokio::test]
async fn discovery_prepare_https_client_parser_and_usage_are_exercised_together() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let wire = "data: {\"id\":\"dummy-id\",\"model\":\"dummy-reported-model\",\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\ndata: {\"obfuscation\":\"padding\"}\n\ndata: {\"id\":\"dummy-id\",\"choices\":[],\"usage\":{ \"prompt_tokens\": 8, \"completion_tokens\": 1, \"prompt_tokens_details\": {\"cached_tokens\": 2} }}\n\ndata: [DONE]\n\n";
        let (net, profile, session, mut received) = activated(
            "synthetic-dummy-key",
            &["dummy-provider-model", "other"],
            vec![answer("200 OK", "text/event-stream", wire.as_bytes())],
        )
        .await;
        let operation = OperationHandle::new([1; 32], SessionRef { key_origin: session.key_origin, key_id: None });
        let mut prepared = OpenAiCompatible
            .prepare(&net, &profile, &session,
                &ModelEntry { canonical: "dummy-model".into(), provider_model: "dummy-provider-model".into() },
                json!({"messages":[{"role":"user","content":"OK"}],"max_tokens":16}), true, 0, operation)
            .await
            .unwrap();
        let (head, body) = net.send_stream(prepared.request).await.unwrap();
        let request = received.recv().await.unwrap();
        assert!(request.head.starts_with("POST /openai/v1/chat/completions HTTP/1.1\r\n"));
        assert!(request.head.lines().any(|line| line.eq_ignore_ascii_case("authorization: Bearer synthetic-dummy-key")));
        let sent: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(sent["model"], "dummy-provider-model");
        assert_eq!(sent["stream"], true);
        assert_eq!(sent["n"], 1);
        assert_eq!(sent["stream_options"]["include_usage"], true);
        assert_eq!(head.status, 200);
        let body: Body = Box::pin(body.map(|part| part.unwrap()));
        let mut events = Events::default();
        let outcome = prepared.parser.parse(&net, &session, &head, body, &mut events).await;
        assert!(outcome.terminated && !outcome.error);
        assert_eq!((events.content, events.ended), (1, 1));
        assert_eq!(outcome.model_reported.as_deref(), Some("dummy-reported-model"));
        assert_eq!(outcome.upstream_id.as_deref(), Some("dummy-id"));
        assert_eq!((outcome.input_tokens, outcome.output_tokens, outcome.cached_tokens), (Some(8), Some(1), Some(2)));
        assert!(outcome.provenance.is_none());
    })
    .await
    .expect("loopback dummy timed out");
}

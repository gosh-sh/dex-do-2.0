use super::*;

/// Providers §2.3: paid actions that are not measured in tokens (search, `server_tool_use`) and
/// cache writes that `prompt_tokens` holds already are not added to the input tokens; the usage with
/// them stays whole in the outcome.
#[tokio::test]
async fn paid_actions_without_tokens_change_none_of_the_counts() {
    let plain =
        r#""prompt_tokens":100,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":20}"#;
    let actions = r#""prompt_tokens":100,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":20,"cache_write_tokens":30},"num_search_queries":3,"citation_tokens":11,"server_tool_use":{"web_search_requests":5}"#;
    for usage in [plain, actions] {
        let object = format!(r#"{{"id":"r","model":"m","choices":[],"usage":{{{usage}}}}}"#);
        let events = format!("data: {object}\n\ndata: [DONE]\n\n");
        for (bytes, stream) in [(object, false), (events, true)] {
            let (outcome, _) = parse(bytes.as_bytes(), stream, bytes.len()).await;
            assert_eq!(
                [
                    outcome.input_tokens,
                    outcome.cached_tokens,
                    outcome.output_tokens
                ],
                [Some(100), Some(20), Some(7)]
            );
            assert_eq!(outcome.usage.unwrap().get(), format!("{{{usage}}}"));
        }
    }
}

/// T §11.2 rule 7: the provider names the lifetime of the written tokens, or the request that the plugin
/// sent does; only the long cache time of the call makes them long.
#[tokio::test]
async fn written_tokens_are_long_only_with_the_long_time_of_the_call() {
    let usage = |written: &str| {
        format!(
            r#"{{"prompt_tokens":12000,"completion_tokens":800,"prompt_tokens_details":{{"cached_tokens":4000{written}}}}}"#
        )
    };
    let none = usage("");
    let plain = usage(r#","cache_write_tokens":7000"#);
    let named = usage(
        r#","cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":3000,"ttl_12h_tokens":4000}"#,
    );
    let hour = json!({"messages":[{"role":"user","content":[
        {"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]});
    let options =
        json!({"messages":[{"role":"user","content":"x"}],"prompt_cache_options":{"ttl":"12h"}});
    let bare = json!({"messages":[{"role":"user","content":"x"}]});
    for (body, long_s, usage, short, long) in [
        (&bare, 43_200, &named, 3_000, 4_000),
        (&hour, 3_600, &named, 7_000, 0),
        (&bare, 0, &named, 7_000, 0),
        (&hour, 3_600, &plain, 0, 7_000),
        (&hour, 43_200, &plain, 7_000, 0),
        (&bare, 3_600, &plain, 7_000, 0),
        (&options, 43_200, &plain, 0, 7_000),
        (&options, 3_600, &plain, 7_000, 0),
        (&hour, 3_600, &none, 0, 0),
    ] {
        let object = format!(r#"{{"id":"r","model":"m","choices":[],"usage":{usage}}}"#);
        let events = format!("data: {object}\n\ndata: [DONE]\n\n");
        for (answer, stream) in [(object, false), (events, true)] {
            let size = answer.len();
            let (outcome, _) =
                answered(body.clone(), stream, long_s, answer.as_bytes(), size).await;
            assert_eq!(
                [
                    outcome.input_tokens,
                    outcome.cached_tokens,
                    outcome.write_short_tokens,
                    outcome.write_long_tokens,
                    outcome.output_tokens
                ],
                [
                    Some(12_000),
                    Some(4_000),
                    Some(short),
                    Some(long),
                    Some(800)
                ],
                "{usage} {long_s}"
            );
        }
    }
}

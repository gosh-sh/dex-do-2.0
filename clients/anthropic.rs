//! The Anthropic Messages API over the buyer SDK: it translates each request to Chat Completions and
//! the answer back.
use std::sync::Arc;

use axum::{
    body::Bytes, extract::State, http::HeaderMap, response::Response, routing::post, Router,
};
use serde_json::{json, Value};
use tee_buyer::sdk::{Answer, Client};

use super::openai::{self, reason};

/// The text of a string or of a list of text blocks.
fn text(content: &Value) -> Result<String, String> {
    match content {
        Value::Null => Ok(String::new()),
        Value::String(text) => Ok(text.clone()),
        blocks => {
            let blocks = blocks.as_array().ok_or("invalid content")?;
            let texts = blocks.iter().map(|block| match block["type"].as_str() {
                Some("text") => Ok(block["text"].as_str().unwrap_or_default().to_owned()),
                // The client's tool search found a tool, which the request now lists.
                Some("tool_reference") => Ok(format!("found the tool {}", block["tool_name"])),
                _ => Err(format!(
                    "a content block {} is not supported",
                    block["type"]
                )),
            });
            Ok(texts.collect::<Result<Vec<_>, _>>()?.join("\n"))
        }
    }
}

/// The Chat Completions messages of one message.
fn messages(message: &Value, out: &mut Vec<Value>) -> Result<(), String> {
    let (role, content) = (&message["role"], &message["content"]);
    let Some(blocks) = content.as_array() else {
        openai::add(out, role, text(content)?);
        return Ok(());
    };
    let (mut texts, mut calls) = (Vec::new(), Vec::new());
    for block in blocks {
        match block["type"].as_str().unwrap_or_default() {
            // Another model cannot read the signed thinking of an earlier answer.
            "thinking" | "redacted_thinking" => {}
            "tool_use" => calls.push(json!({"id": block["id"], "type": "function", "function":
                {"name": block["name"], "arguments": block["input"].to_string()}})),
            // The results of a message come before its text, as Chat Completions wants them.
            "tool_result" => out.push(json!({"role": "tool", "tool_call_id": block["tool_use_id"],
                "content": text(&block["content"])?})),
            _ => texts.push(block.clone()),
        }
    }
    if !texts.is_empty() || !calls.is_empty() {
        openai::add(out, role, text(&json!(texts))?);
    }
    if !calls.is_empty() {
        let last = out.len() - 1;
        out[last]["tool_calls"] = json!(calls);
    }
    Ok(())
}

/// The Chat Completions request of a Messages request.
fn request(body: &Value) -> Result<Value, String> {
    let mut all = Vec::new();
    let system = text(&body["system"])?;
    if !system.is_empty() {
        openai::add(&mut all, &json!("system"), system);
    }
    for message in body["messages"].as_array().ok_or("no messages")? {
        messages(message, &mut all)?;
    }
    let mut chat = json!({"messages": all});
    for (from, to) in [
        ("model", "model"),
        ("max_tokens", "max_tokens"),
        ("stream", "stream"),
        ("temperature", "temperature"),
        ("top_p", "top_p"),
        ("stop_sequences", "stop"),
    ] {
        if !body[from].is_null() {
            chat[to] = body[from].clone();
        }
    }
    let mut tools = Vec::new();
    for tool in body["tools"].as_array().into_iter().flatten() {
        // A client sends this empty tool to keep its tool search on; no model may call it.
        if tool["name"] == "DeferredToolPlaceholder" {
            continue;
        }
        if !matches!(tool["type"].as_str(), None | Some("custom")) {
            return Err(format!("the server tool {} is not supported", tool["type"]));
        }
        let mut function = json!({"name": tool["name"], "parameters": tool["input_schema"]});
        if !tool["description"].is_null() {
            function["description"] = tool["description"].clone();
        }
        tools.push(json!({"type": "function", "function": function}));
    }
    if !tools.is_empty() {
        chat["tools"] = json!(tools);
        let choice = &body["tool_choice"];
        chat["tool_choice"] = match choice["type"].as_str() {
            None | Some("auto") => json!("auto"),
            Some("any") => json!("required"),
            Some("none") => json!("none"),
            _ => json!({"type": "function", "function": {"name": choice["name"]}}),
        };
        if choice["disable_parallel_tool_use"] == true {
            chat["parallel_tool_calls"] = json!(false);
        }
    }
    Ok(chat)
}

/// The tokens of an answer. This API counts the tokens read from the cache and those written to it
/// beside `input_tokens`, Chat Completions as parts of the input. What the provider did not report is
/// null and stays in `input_tokens`, and so do both parts if they are more than the input. Only the
/// output has no null in this API.
fn usage(chat: &Value) -> Value {
    let count = |value: &Value| value.as_u64();
    let input = count(&chat["prompt_tokens"]);
    let details = &chat["prompt_tokens_details"];
    let mut parts = [
        count(&details["cached_tokens"]),
        count(&details["cache_write_tokens"]),
    ];
    let [read, written] = parts.map(|part| part.unwrap_or(0));
    let plain = input.and_then(|input| input.checked_sub(read));
    let plain = plain.and_then(|rest| rest.checked_sub(written));
    if plain.is_none() {
        parts = [None; 2];
    }
    json!({"input_tokens": plain.or(input),
        "cache_read_input_tokens": parts[0], "cache_creation_input_tokens": parts[1],
        "output_tokens": count(&chat["completion_tokens"]).unwrap_or(0)})
}

/// The Messages answer `id` of a whole Chat Completions answer.
fn message(id: &str, chat: &Value) -> Value {
    let (choice, mut content) = (&chat["choices"][0], Vec::new());
    if let Some(text) = choice["message"]["content"]
        .as_str()
        .filter(|text| !text.is_empty())
    {
        content.push(json!({"type": "text", "text": text}));
    }
    for call in openai::calls(choice) {
        let arguments = openai::arguments(call);
        // The input is an object in this API. A client refuses one that does not fit its tool and tells
        // the model, so other arguments go to it inside of one: the answer is paid already.
        let input = match serde_json::from_str::<Value>(arguments) {
            Ok(input) if input.is_object() => input,
            _ => json!({"INVALID_JSON": arguments}),
        };
        content.push(json!({"type": "tool_use", "id": call["id"],
            "name": call["function"]["name"], "input": input}));
    }
    // Some providers give the reason `stop` for an answer with a tool call.
    let called = content
        .last()
        .is_some_and(|last| last["type"] == "tool_use");
    let reason = match choice["finish_reason"].as_str() {
        Some("length") => "max_tokens",
        Some("content_filter") => "refusal",
        _ if called => "tool_use",
        _ => "end_turn",
    };
    json!({"id": id, "type": "message", "role": "assistant", "model": chat["model"],
        "content": content, "stop_reason": reason, "stop_sequence": null,
        "usage": usage(&chat["usage"])})
}

fn error(status: u16, message: &str) -> Value {
    let kind = match status {
        400 | 422 => "invalid_request_error",
        401 => "authentication_error",
        402 => "billing_error",
        403 => "permission_error",
        404 => "not_found_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        504 => "timeout_error",
        _ => "api_error",
    };
    let mut body = json!({"type": "error", "error": {"type": kind, "message": message}});
    if status == 404 {
        body["error"]["code"] = json!("model_not_found");
    }
    body
}

/// One event of a Messages stream.
fn event(mut data: Value, kind: &str) -> String {
    data["type"] = json!(kind);
    format!("event: {kind}\ndata: {data}\n\n")
}

/// The events of an answer: its text as it arrives, and at its end its tool calls, each whole, its
/// stop reason and its usage. A chunk without text gives a `ping`.
struct Message {
    /// Unlike that of every other answer: a client puts together what has the same id.
    id: String,
    model: Value,
    started: bool,
    text: bool,
}

impl openai::Events for Message {
    fn text(&mut self, text: &str) -> String {
        let mut out = String::new();
        if !self.started {
            self.started = true;
            let message = json!({"id": self.id, "type": "message", "role": "assistant",
                "model": self.model, "content": [], "stop_reason": null, "stop_sequence": null,
                "usage": {"input_tokens": 0, "output_tokens": 0}});
            out += &event(json!({ "message": message }), "message_start");
        }
        if text.is_empty() {
            return out + &event(json!({}), "ping");
        }
        if !self.text {
            self.text = true;
            let block = json!({"type": "text", "text": ""});
            out += &event(
                json!({"index": 0, "content_block": block}),
                "content_block_start",
            );
        }
        let delta = json!({"type": "text_delta", "text": text});
        out + &event(json!({"index": 0, "delta": delta}), "content_block_delta")
    }

    fn end(&mut self, answer: Result<Value, String>) -> String {
        let message = match answer {
            Ok(chat) => message(&self.id, &chat),
            Err(reason) => return event(error(502, &reason), "error"),
        };
        let mut out = String::new();
        for (index, block) in message["content"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if block["type"] == "tool_use" {
                let mut start = block.clone();
                start["input"] = json!({});
                let start = json!({"index": index, "content_block": start});
                out += &event(start, "content_block_start");
                let input = block["input"].to_string();
                let delta = json!({"type": "input_json_delta", "partial_json": input});
                out += &event(
                    json!({"index": index, "delta": delta}),
                    "content_block_delta",
                );
            }
            out += &event(json!({ "index": index }), "content_block_stop");
        }
        let delta = json!({"stop_reason": message["stop_reason"], "stop_sequence": null});
        let delta = json!({"delta": delta, "usage": message["usage"]});
        out + &event(delta, "message_delta") + &event(json!({}), "message_stop")
    }
}

async fn answer(
    client: &Client,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, (u16, String)> {
    let body: Value = serde_json::from_slice(body).map_err(|error| (400, error.to_string()))?;
    let chat = request(&body).map_err(|error| (400, error))?;
    // C7: a coding client names its session, subagents included, in a header of its own.
    let session = openai::session_id(headers)
        .or_else(|| headers.get("x-claude-code-session-id")?.to_str().ok());
    let (id, answer) = openai::call(client, chat, session).await?;
    let id = format!("msg_{id}");
    let stream = match answer {
        Answer::Stream(stream) => stream,
        Answer::Json(200, chat) => {
            let mut message = message(&id, &chat);
            // A whole answer has no null for its input either.
            let input = &mut message["usage"]["input_tokens"];
            if input.is_null() {
                *input = json!(0);
            }
            return Ok(openai::reply(200, &message));
        }
        Answer::Json(status, body) => return Err((status, reason(&body))),
    };
    let message = Message {
        id,
        model: body["model"].clone(),
        started: false,
        text: false,
    };
    Ok(openai::translated(stream, message))
}

/// `POST /v1/messages`.
pub fn routes() -> Router<Arc<Client>> {
    let answer = async |State(client): State<Arc<Client>>, headers: HeaderMap, body: Bytes| {
        let answered = answer(&client, &headers, &body).await;
        answered.unwrap_or_else(|(status, message)| openai::reply(status, &error(status, &message)))
    };
    Router::new().route("/v1/messages", post(answer))
}

#[cfg(test)]
#[test]
fn an_unsold_model_uses_the_messages_error_format() {
    let (status, message) = openai::no_answer(&tee_buyer::sdk::Error::NoOffer, "absent-model");
    let body = error(status, &message);
    assert_eq!(status, 404);
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "not_found_error");
    assert_eq!(body["error"]["code"], "model_not_found");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("absent-model"));
}

//! The OpenAI Responses API over the buyer SDK, which keeps no response: it translates each request
//! to Chat Completions and the answer back.
use std::{sync::Arc, time::SystemTime};

use axum::{
    body::Bytes, extract::State, http::HeaderMap, response::Response, routing::post, Router,
};
use serde_json::{json, Value};
use tee_buyer::sdk::{Answer, Client};

use super::openai;

/// The text of a string or of a list of text parts.
fn text(content: &Value) -> Result<String, String> {
    if let Some(text) = content.as_str() {
        return Ok(text.to_owned());
    }
    let parts = content.as_array().ok_or("invalid content")?;
    let texts = parts.iter().map(|part| match part["type"].as_str() {
        Some("input_text" | "output_text") => Ok(part["text"].as_str().unwrap_or_default()),
        _ => Err(format!("a content part {} is not supported", part["type"])),
    });
    Ok(texts.collect::<Result<Vec<_>, _>>()?.join("\n"))
}

/// The name of a tool. Chat Completions has no namespaces, so a tool of one gets both names.
fn name(tool: &Value, namespace: &Value) -> String {
    let name = tool["name"].as_str().unwrap_or_default();
    let namespace = namespace.as_str();
    namespace.map_or(name.to_owned(), |space| format!("{space}__{name}"))
}

/// The functions of the request, each with its namespace.
fn functions(body: &Value) -> Result<Vec<(&Value, &Value)>, String> {
    let mut functions = Vec::new();
    for tool in body["tools"].as_array().into_iter().flatten() {
        if tool["type"] == "namespace" {
            let tools = tool["tools"].as_array().into_iter().flatten();
            functions.extend(tools.map(|inner| (inner, &tool["name"])));
        } else {
            functions.push((tool, &Value::Null));
        }
    }
    match functions
        .iter()
        .find(|(tool, _)| tool["type"] != "function")
    {
        Some((tool, _)) => Err(format!("a tool {} is not supported", tool["type"])),
        None => Ok(functions),
    }
}

/// The Chat Completions messages of the instructions and the input.
fn messages(body: &Value) -> Result<Vec<Value>, String> {
    let mut items = Vec::new();
    if body["instructions"].is_string() {
        items.push(json!({"role": "system", "content": body["instructions"]}));
    }
    match &body["input"] {
        Value::Array(input) => items.extend(input.iter().cloned()),
        input => items.push(json!({"role": "user", "content": input})),
    }
    let mut all: Vec<Value> = Vec::new();
    for item in &items {
        match item["type"].as_str().unwrap_or("message") {
            "message" => openai::add(&mut all, &item["role"], text(&item["content"])?),
            "function_call" => {
                let call = json!({"id": item["call_id"], "type": "function", "function":
                    {"name": name(item, &item["namespace"]), "arguments": item["arguments"]}});
                match all.last_mut().filter(|last| last["role"] == "assistant") {
                    Some(last) => match last["tool_calls"].as_array_mut() {
                        Some(calls) => calls.push(call),
                        None => last["tool_calls"] = json!([call]),
                    },
                    None => all.push(json!({"role": "assistant", "content": "",
                        "tool_calls": [call]})),
                }
            }
            "function_call_output" => all.push(json!({"role": "tool",
                "tool_call_id": item["call_id"], "content": text(&item["output"])?})),
            // Another model cannot read the reasoning of an earlier answer.
            "reasoning" => {}
            kind => return Err(format!("an input item \"{kind}\" is not supported")),
        }
    }
    Ok(all)
}

/// The Chat Completions request of a Responses request.
fn request(body: &Value) -> Result<Value, String> {
    if body["store"] == true || body["background"] == true {
        return Err("nothing is stored here: `store` and `background` must be false".into());
    }
    for stored in ["previous_response_id", "conversation", "prompt"] {
        if !body[stored].is_null() {
            return Err(format!(
                "nothing is stored here: send the whole input without `{stored}`"
            ));
        }
    }
    let mut chat = json!({"messages": messages(body)?});
    for (from, to) in [
        (&body["model"], "model"),
        (&body["stream"], "stream"),
        (&body["session_id"], "session_id"),
        (&body["max_output_tokens"], "max_tokens"),
        (&body["temperature"], "temperature"),
        (&body["top_p"], "top_p"),
        (&body["reasoning"]["effort"], "reasoning_effort"),
    ] {
        if !from.is_null() {
            chat[to] = from.clone();
        }
    }
    let format = &body["text"]["format"];
    match format["type"].as_str() {
        None | Some("text") => {}
        Some("json_schema") => {
            let mut schema = format.clone();
            if let Some(schema) = schema.as_object_mut() {
                schema.remove("type");
            }
            chat["response_format"] = json!({"type": "json_schema", "json_schema": schema});
        }
        Some(_) => chat["response_format"] = format.clone(),
    }
    let mut tools = Vec::new();
    for (tool, namespace) in functions(body)? {
        let mut function = json!({ "name": name(tool, namespace) });
        for field in ["description", "parameters", "strict"] {
            if !tool[field].is_null() {
                function[field] = tool[field].clone();
            }
        }
        tools.push(json!({"type": "function", "function": function}));
    }
    if !tools.is_empty() {
        chat["tools"] = json!(tools);
        let choice = &body["tool_choice"];
        chat["tool_choice"] = match choice["type"].as_str() {
            Some("function") => json!({"type": "function",
                "function": {"name": name(choice, &choice["namespace"])}}),
            Some(kind) => return Err(format!("the tool choice \"{kind}\" is not supported")),
            None if choice.is_null() => json!("auto"),
            None => choice.clone(),
        };
        if body["parallel_tool_calls"] == false {
            chat["parallel_tool_calls"] = json!(false);
        }
    }
    Ok(chat)
}

/// The tokens of an answer; none if the provider did not report the input or the output.
fn usage(chat: &Value) -> Value {
    let count = |value: &Value| value.as_u64();
    let (input, output) = (
        count(&chat["prompt_tokens"]),
        count(&chat["completion_tokens"]),
    );
    let Some((input, output)) = input.zip(output) else {
        return Value::Null;
    };
    let parts = &chat["prompt_tokens_details"];
    // This format has the details only with a number of cached tokens.
    let mut details = Value::Null;
    if let Some(cached) = count(&parts["cached_tokens"]) {
        details = json!({ "cached_tokens": cached });
        if let Some(written) = count(&parts["cache_write_tokens"]) {
            details["cache_write_tokens"] = json!(written);
        }
    }
    let reasoning = count(&chat["completion_tokens_details"]["reasoning_tokens"]);
    json!({"input_tokens": input, "input_tokens_details": details, "output_tokens": output,
        "output_tokens_details": reasoning.map(|tokens| json!({"reasoning_tokens": tokens})),
        "total_tokens": input.saturating_add(output)})
}

/// The response to one request: its object, with the `body` that it answers.
struct Reply {
    body: Value,
    /// The end of each id of the response.
    id: String,
    object: Value,
    /// The number of the next event.
    number: u64,
    text: bool,
}

impl Reply {
    fn new(body: Value, id: String) -> Self {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let object = json!({"id": format!("resp_{id}"), "object": "response",
            "created_at": now.map_or(0, |now| now.as_secs()), "status": "in_progress",
            "model": body["model"], "output": [], "usage": null, "error": null,
            "incomplete_details": null, "previous_response_id": null, "store": false});
        Self {
            body,
            id,
            object,
            number: 0,
            text: false,
        }
    }

    fn message(&self, status: &str, content: Value) -> Value {
        json!({"type": "message", "id": format!("msg_{}", self.id), "role": "assistant",
            "status": status, "content": content})
    }

    /// Takes the whole Chat Completions answer into the object.
    fn finish(&mut self, chat: &Value) {
        let (choice, mut output) = (&chat["choices"][0], Vec::new());
        let text = choice["message"]["content"].as_str().unwrap_or_default();
        if !text.is_empty() {
            output.push(self.message("completed", json!([part(text)])));
        }
        for (index, call) in openai::calls(choice).enumerate() {
            let mut item = json!({"type": "function_call", "id": format!("fc_{}_{index}", self.id),
                "call_id": call["id"], "name": call["function"]["name"],
                "arguments": openai::arguments(call), "status": "completed"});
            let functions = functions(&self.body).unwrap_or_default();
            let mut spaces = functions.iter().filter(|(_, space)| space.is_string());
            if let Some((tool, space)) =
                spaces.find(|(tool, space)| item["name"] == name(tool, space))
            {
                item["name"] = tool["name"].clone();
                item["namespace"] = (*space).clone();
            }
            output.push(item);
        }
        let reason = match choice["finish_reason"].as_str() {
            Some("length") => Some("max_output_tokens"),
            Some("content_filter") => Some("content_filter"),
            _ => None,
        };
        self.object["status"] = json!(reason.map_or("completed", |_| "incomplete"));
        self.object["incomplete_details"] = json!(reason.map(|reason| json!({"reason": reason})));
        self.object["output"] = json!(output);
        self.object["usage"] = usage(&chat["usage"]);
    }

    fn event(&mut self, kind: &str, mut data: Value) -> String {
        data["type"] = json!(kind);
        data["sequence_number"] = json!(self.number);
        self.number += 1;
        format!("event: {kind}\ndata: {data}\n\n")
    }

    fn state(&mut self, kind: &str) -> String {
        self.event(kind, json!({"response": self.object}))
    }

    /// An event of the text, the first part of the first output item.
    fn text_event(&mut self, kind: &str, field: &str, value: Value) -> String {
        let id = format!("msg_{}", self.id);
        let mut data = json!({"item_id": id, "output_index": 0, "content_index": 0});
        data[field] = value;
        self.event(kind, data)
    }
}

fn part(text: &str) -> Value {
    json!({"type": "output_text", "text": text, "annotations": []})
}

/// The text goes out as it arrives, and each tool call whole at the end. A chunk without text repeats
/// `response.in_progress`.
impl openai::Events for Reply {
    fn text(&mut self, text: &str) -> String {
        let mut out = String::new();
        if self.number == 0 {
            out += &self.state("response.created");
        }
        if text.is_empty() {
            return out + &self.state("response.in_progress");
        }
        if !self.text {
            self.text = true;
            let item = json!({"output_index": 0, "item": self.message("in_progress", json!([]))});
            out += &self.event("response.output_item.added", item);
            out += &self.text_event("response.content_part.added", "part", part(""));
        }
        out + &self.text_event("response.output_text.delta", "delta", json!(text))
    }

    fn end(&mut self, answer: Result<Value, String>) -> String {
        match answer {
            Ok(chat) => self.finish(&chat),
            Err(reason) => {
                self.object["status"] = json!("failed");
                self.object["error"] = json!({"code": "server_error", "message": reason});
                return self.state("response.failed");
            }
        }
        let (mut out, output) = (String::new(), self.object["output"].clone());
        for (index, item) in output.as_array().into_iter().flatten().enumerate() {
            if item["type"] == "message" {
                let part = &item["content"][0];
                out += &self.text_event("response.output_text.done", "text", part["text"].clone());
                out += &self.text_event("response.content_part.done", "part", part.clone());
            } else {
                let mut start = item.clone();
                start["status"] = json!("in_progress");
                start["arguments"] = json!("");
                let start = json!({"output_index": index, "item": start});
                out += &self.event("response.output_item.added", start);
                for (kind, field) in [("delta", "delta"), ("done", "arguments")] {
                    let mut data = json!({"item_id": item["id"], "output_index": index});
                    data[field] = item["arguments"].clone();
                    out += &self.event(&format!("response.function_call_arguments.{kind}"), data);
                }
            }
            let item = json!({"output_index": index, "item": item});
            out += &self.event("response.output_item.done", item);
        }
        let status = self.object["status"].as_str().unwrap_or_default();
        let last = format!("response.{status}");
        out + &self.state(&last)
    }
}

async fn respond(State(client): State<Arc<Client>>, headers: HeaderMap, body: Bytes) -> Response {
    let body = serde_json::from_slice(&body).map_err(|error| error.to_string());
    let (body, chat) = match body.and_then(|body: Value| Ok((request(&body)?, body))) {
        Ok((chat, body)) => (body, chat),
        Err(reason) => return openai::error(400, reason),
    };
    // C7: some clients name their session in this header.
    let session = openai::session_id(&headers).or_else(|| headers.get("session-id")?.to_str().ok());
    let (id, answer) = match openai::call(&client, chat, session).await {
        Ok(answered) => answered,
        Err((status, message)) => return openai::error(status, message),
    };
    let mut reply = Reply::new(body, id);
    match answer {
        Answer::Stream(stream) => openai::translated(stream, reply),
        Answer::Json(200, chat) => {
            reply.finish(&chat);
            openai::reply(200, &reply.object)
        }
        Answer::Json(status, body) => openai::reply(status, &body),
    }
}

/// `POST /v1/responses`.
pub fn routes() -> Router<Arc<Client>> {
    Router::new().route("/v1/responses", post(respond))
}

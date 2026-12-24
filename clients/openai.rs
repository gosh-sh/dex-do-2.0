//! The OpenAI Chat Completions API over the buyer SDK, and what the other two APIs, which translate to
//! it and back, have in common.
use std::{convert::Infallible, sync::Arc};

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};
use tee_buyer::sdk::{Answer, Client, Error, Stream};

/// A JSON answer. The SDK has tried the other sellers already, and a request without an answer can
/// have run, so client libraries are told to send no request again by themselves.
pub fn reply(status: u16, body: &Value) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = [
        ("content-type", "application/json"),
        ("x-should-retry", "false"),
    ];
    (status, headers, body.to_string()).into_response()
}

/// A call without an answer.
pub fn no_answer(error: &Error) -> (u16, String) {
    (502, format!("no seller answered: {error:?}"))
}

/// An error in the format of the OpenAI APIs.
pub fn error(status: u16, message: String) -> Response {
    let error = json!({"message": message, "type": "api_error", "param": null, "code": null});
    reply(status, &json!({ "error": error }))
}

/// The message of a Chat Completions error. A service between the seller and the provider adds the
/// provider's own words as `metadata.raw`: its answer, whose message is often the only reason.
pub fn reason(body: &Value) -> String {
    let error = &body["error"];
    let message = error["message"].as_str();
    let message = message.map_or_else(|| body.to_string(), str::to_owned);
    let Some(raw) = error["metadata"]["raw"].as_str() else {
        return message;
    };
    let provider = serde_json::from_str::<Value>(raw).unwrap_or_default();
    let own = provider["error"]["message"].as_str().unwrap_or(raw);
    format!("{message}: {own}")
}

/// An answer of the event stream `body`.
fn event_stream(body: Body) -> Response {
    ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response()
}

/// Adds a message with the text `content` to a translated request. The templates of some models take
/// only one system message, at the start: those there become one, and a later one becomes a marked
/// message of the user. At its place it keeps its meaning, and the request still begins with the one
/// before it, which the provider has in its cache.
pub fn add(all: &mut Vec<Value>, role: &Value, content: String) {
    if role != "system" && role != "developer" {
        all.push(json!({"role": role, "content": content}));
    } else if all.is_empty() {
        all.push(json!({"role": "system", "content": content}));
    } else if all.len() == 1 && all[0]["role"] == "system" {
        let first = all[0]["content"].as_str().unwrap_or_default();
        all[0]["content"] = json!(format!("{first}\n\n{content}"));
    } else {
        let content = format!("<system-reminder>\n{content}\n</system-reminder>");
        all.push(json!({"role": "user", "content": content}));
    }
}

/// The tool calls of an answer without the one that its end cut: at the limit of its tokens or by the
/// provider's filter.
pub fn calls(choice: &Value) -> impl Iterator<Item = &Value> {
    let cut = matches!(
        choice["finish_reason"].as_str(),
        Some("length" | "content_filter")
    );
    let calls = choice["message"]["tool_calls"].as_array();
    calls.into_iter().flatten().filter(move |call| {
        let arguments = call["function"]["arguments"].as_str().unwrap_or_default();
        !cut || serde_json::from_str::<Value>(arguments).is_ok()
    })
}

/// The arguments of a tool call as the model wrote them; an empty object for a call without any, which
/// some providers send as an empty text or as `null`.
pub fn arguments(call: &Value) -> &str {
    let arguments = call["function"]["arguments"].as_str().unwrap_or_default();
    match arguments.trim() {
        "" | "null" => "{}",
        _ => arguments,
    }
}

/// The call of a translated API: its answer with an id of its own, or a status and the reason why
/// there is none. An error that the seller sent with the status 200 is no answer.
pub async fn call(
    client: &Client,
    chat: Value,
    session: Option<&str>,
) -> Result<(String, Answer), (u16, String)> {
    let called = client.call(chat, session).await;
    let (request, answer) = called.map_err(|error| no_answer(&error))?;
    match &answer {
        Answer::Json(200, body) if !body["error"].is_null() => return Err((502, reason(body))),
        _ => {}
    }
    // The short name of the deal, as the program tells it.
    let deal = request.stream[32..36].iter();
    let deal: String = deal.map(|byte| format!("{byte:02x}")).collect();
    Ok((format!("{deal}_{}", request.n), answer))
}

/// The events of another API for a streamed Chat Completions answer.
pub trait Events: Send + 'static {
    /// The events of the next part of the answer with its `text`, which is often empty.
    fn text(&mut self, text: &str) -> String;
    /// The last events: those of the whole answer, or of the reason why there is none.
    fn end(&mut self, answer: Result<Value, String>) -> String;
}

/// The event stream that `events` makes of `stream`.
pub fn translated(stream: Stream, events: impl Events) -> Response {
    // The answer up to here, and how much of it has gone out.
    let state = Some((stream, Vec::new(), 0, events));
    let events = futures_util::stream::unfold(state, |state| async {
        let (mut stream, mut read, mut sent, mut events) = state?;
        let ended = match stream.chunk().await {
            Ok(Some(chunk)) => {
                read.extend(chunk);
                let mut texts = String::new();
                // A chunk can end inside a line.
                if let Some(end) = read[sent..].iter().rposition(|byte| *byte == b'\n') {
                    for chat in tee_buyer::events(&read[sent..sent + end]) {
                        texts += chat["choices"][0]["delta"]["content"]
                            .as_str()
                            .unwrap_or_default();
                    }
                    sent += end + 1;
                }
                let out = events.text(&texts);
                return Some((Ok::<_, Infallible>(out), Some((stream, read, sent, events))));
            }
            Ok(None) => match tee_buyer::terminal_error(&read) {
                Some(error) => Err(reason(&error)),
                None => Ok(tee_buyer::collect(&read)),
            },
            Err(_) => Err("the answer broke off".into()),
        };
        Some((Ok(events.end(ended)), None))
    });
    event_stream(Body::from_stream(events))
}

/// M C7: the header that can name the session of a call.
pub fn session_id(headers: &HeaderMap) -> Option<&str> {
    headers.get("x-session-id")?.to_str().ok()
}

fn unchanged(stream: Stream) -> Body {
    let chunks = futures_util::stream::try_unfold(stream, |mut stream| async {
        let chunk = stream.chunk().await;
        let chunk = chunk.map_err(|_| std::io::Error::other("the answer broke off"))?;
        Ok::<_, std::io::Error>(chunk.map(|chunk| (chunk, stream)))
    });
    Body::from_stream(chunks)
}

async fn chat(State(client): State<Arc<Client>>, headers: HeaderMap, body: Bytes) -> Response {
    let body: Value = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(reason) => return error(400, reason.to_string()),
    };
    match client.call(body, session_id(&headers)).await {
        Ok((_, Answer::Stream(stream))) => event_stream(unchanged(stream)),
        Ok((_, Answer::Json(status, body))) => reply(status, &body),
        Err(reason) => {
            let (status, message) = no_answer(&reason);
            error(status, message)
        }
    }
}

/// `POST /v1/chat/completions`, and `GET /v1/models` with these models.
pub fn routes(models: &[String]) -> Router<Arc<Client>> {
    let models = models
        .iter()
        .map(|model| json!({"id": model, "object": "model"}));
    let models = json!({"object": "list", "data": models.collect::<Vec<_>>()});
    Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/models", get(async move || reply(200, &models)))
}

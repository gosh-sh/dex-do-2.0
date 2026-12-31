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
use tee_buyer::sdk::{Answer, Client, Error, Stream, UPDATE};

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

/// The status of a request that may have run. Not every client library reads `x-should-retry`: many
/// repeat 408, 409, 429 and each 5xx by themselves, and the buyer would pay twice.
const MAY_HAVE_RUN: u16 = 424;

/// The status that an application gets for the seller's error `body`: its own only for a request that
/// the seller refused, or whose end its certificate tells.
fn known(status: u16, body: &Value) -> u16 {
    let error = &body["error"];
    let refused = status == 503 && matches!(error["code"].as_str(), Some("busy" | "not_ready"));
    if !matches!(status, 408 | 500..) || refused || error["metadata"]["certificate"].is_object() {
        return status;
    }
    MAY_HAVE_RUN
}

/// A call without an answer.
pub fn no_answer(error: &Error, model: &str) -> (u16, String) {
    let message = match error {
        Error::Outdated => UPDATE.into(),
        Error::NoOffer => return (404, format!("No seller offers the model '{model}'.")),
        Error::NoAnswer(None) => format!("No seller answered the request for '{model}'."),
        Error::NoAnswer(Some(_)) => {
            let message = "No seller answered the request for";
            let message = format!("{message} '{model}'. The request may have run.");
            return (MAY_HAVE_RUN, message);
        }
        Error::Transport => "The market could not be reached.".into(),
        Error::NoFunds { .. } => "The buyer wallet has insufficient funds.".into(),
        Error::Failed | Error::Refused(_) => "The order could not be completed.".into(),
        Error::Invalid => "The request is invalid.".into(),
        Error::UnknownSession => "The session is unknown.".into(),
        Error::Unavailable => "The selected offer is unavailable.".into(),
        Error::Insufficient { .. } => "The payment is below the minimum.".into(),
        Error::Pending => "An earlier payment is still pending.".into(),
        Error::Closed => "The deal is closing.".into(),
    };
    (502, message)
}

/// An error in the format of the OpenAI APIs.
pub fn error(status: u16, message: String) -> Response {
    let (kind, code) = if status == 404 {
        ("invalid_request_error", Some("model_not_found"))
    } else {
        ("api_error", None)
    };
    let error = json!({"message": message, "type": kind, "param": null, "code": code});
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
    let model = chat["model"].as_str().unwrap_or_default().to_owned();
    let called = client.call(chat, session).await;
    let (request, answer) = called.map_err(|error| no_answer(&error, &model))?;
    let answer = match answer {
        // Technical section 12.3: an error after the head of a 200 answer is the outcome 502, and it
        // has no invoice (section 10.6, step 13).
        Answer::Json(200, body) if !body["error"].is_null() => return Err((502, reason(&body))),
        Answer::Json(status, body) => Answer::Json(known(status, &body), body),
        stream => stream,
    };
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
                        texts += &tee_buyer::text(&chat["choices"][0]["delta"]);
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
    let model = body["model"].as_str().unwrap_or_default().to_owned();
    match client.call(body, session_id(&headers)).await {
        Ok((_, Answer::Stream(stream))) => event_stream(unchanged(stream)),
        Ok((_, Answer::Json(status, body))) => reply(known(status, &body), &body),
        Err(reason) => {
            let (status, message) = no_answer(&reason, &model);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unsold_model_and_no_answer_have_different_errors() {
        let (status, message) = no_answer(&Error::NoOffer, "absent-model");
        assert_eq!(status, 404);
        assert!(message.contains("absent-model"));
        let response = error(status, message);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["code"], "model_not_found");
        assert_eq!(body["error"]["type"], "invalid_request_error");

        let (status, message) = no_answer(&Error::NoAnswer(None), "sold-model");
        assert_eq!(status, 502);
        assert_eq!(message, "No seller answered the request for 'sold-model'.");
    }

    /// A client that knows only the status repeats 408, 409, 425, 429 and each 5xx by itself.
    fn repeated(status: u16) -> bool {
        matches!(status, 408 | 409 | 425 | 429 | 500..)
    }

    #[tokio::test]
    async fn no_client_repeats_a_request_that_may_have_run() {
        let request = tee_buyer::sdk::Request {
            stream: [0; 64],
            n: 1,
        };
        let (status, message) = no_answer(&Error::NoAnswer(Some(request)), "sold-model");
        assert!(message.contains("may have run"));
        assert!(!repeated(status), "{status}");
        let response = error(status, message);
        assert!(!repeated(response.status().as_u16()));
        assert_eq!(response.headers()["x-should-retry"], "false");
    }

    #[test]
    fn an_error_without_a_refusal_does_not_look_repeatable() {
        let front = Value::Null;
        let code = |code: &str| json!({"error": {"code": code, "message": ""}});
        for status in [408, 500, 502, 503, 504] {
            assert!(!repeated(known(status, &front)), "{status}");
            assert!(!repeated(known(status, &code("internal"))), "{status}");
        }
        // These did not run, or their certificate says how they ended.
        assert_eq!(known(503, &code("busy")), 503);
        assert_eq!(known(503, &code("not_ready")), 503);
        assert_eq!(known(429, &code("rate_limited")), 429);
        let certified = json!({"error": {"metadata": {"certificate": {"code": 502}}}});
        assert_eq!(known(502, &certified), 502);
        assert_eq!(known(400, &front), 400);
    }
}

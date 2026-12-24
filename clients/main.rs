//! Three chat APIs on this computer over one buyer SDK client: `chat-api CONFIG PORT MODEL...`.
//! See `README.md`.
use std::{path::Path, sync::Arc};

use axum::{
    extract::{DefaultBodyLimit, Request},
    http::{header, StatusCode},
    middleware::{from_fn, Next},
    response::IntoResponse,
    Router,
};
use tee_buyer::sdk::{Client, Config, Opened};

mod anthropic;
mod openai;
mod responses;

/// The APIs, only for programs of this computer: a web page sends an `Origin`, or the `Host` of its
/// own name.
pub fn app(client: Arc<Client>, models: &[String]) -> Router {
    let guard = from_fn(async |request: Request, next: Next| {
        let headers = request.headers();
        let host = headers
            .get(header::HOST)
            .and_then(|host| host.to_str().ok());
        let host = host.map(|host| host.rsplit_once(':').map_or(host, |(name, _)| name));
        if !matches!(host, Some("127.0.0.1" | "localhost")) || headers.contains_key(header::ORIGIN)
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        next.run(request).await
    });
    openai::routes(models)
        .merge(anthropic::routes())
        .merge(responses::routes())
        .with_state(client)
        .layer(DefaultBodyLimit::disable())
        .layer(guard)
}

/// Ctrl-C ends the program and leaves the deals open.
#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [config, port, models @ ..] = args.as_slice() else {
        return Err("usage: chat-api CONFIG PORT MODEL...".into());
    };
    let port: u16 = port.parse().map_err(|_| "invalid PORT")?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await;
    let listener = listener.map_err(|error| error.to_string())?;
    let Opened {
        client,
        chain,
        block,
    } = Client::open(&Config::read(Path::new(config))?, models, true).await?;
    let client = Arc::new(client);
    let trouble = || chain.send_error().or_else(|| chain.view_error());
    eprintln!("ready on http://127.0.0.1:{port}");
    tokio::select! {
        ended = axum::serve(listener, app(client.clone(), models)) => {
            ended.map_err(|error| error.to_string())
        }
        () = client.news(trouble, block, |line| eprintln!("{line}")) => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

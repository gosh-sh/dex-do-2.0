//! The error form of technical specification §8.2 with the codes of GOSH Sandbox
//! Interfaces §4: 400 `malformed`, 401 `bad_signature`, 404 `not_found`, 503 `not_ready`.

use axum::{
    body::Body,
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use serde_json::json;

pub(crate) struct Refusal(StatusCode, &'static str);

impl Refusal {
    pub(crate) const MALFORMED: Self = Self(StatusCode::BAD_REQUEST, "malformed");
    pub(crate) const NOT_FOUND: Self = Self(StatusCode::NOT_FOUND, "not_found");
    pub(crate) const NOT_READY: Self = Self(StatusCode::SERVICE_UNAVAILABLE, "not_ready");
    pub(crate) const BAD_SIGNATURE: Self = Self(StatusCode::UNAUTHORIZED, "bad_signature");
    pub(crate) const ENVD: Self = Self(StatusCode::BAD_GATEWAY, "provider_error");

    /// The error form of technical specification §8.2.
    pub(crate) fn response(self) -> Response {
        let message = match self.1 {
            "malformed" => "the request is outside the supported subset",
            "not_found" => "no such operation",
            "not_ready" => "a required authority or evidence is absent",
            "bad_signature" => "a signature does not verify",
            _ => "the sandbox runtime did not answer",
        };
        let mut response = Response::new(Body::from(
            json!({"error":{"code":self.1,"message":message}}).to_string(),
        ));
        *response.status_mut() = self.0;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response
    }
}

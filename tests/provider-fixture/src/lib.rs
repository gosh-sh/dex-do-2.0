//! External, dev-only provider fixture for technical specification §18.7.
//! Its NDJSON protocol ends with a `completed` event and uses native input/output
//! usage fields. It is not a supported provider or a release plugin.

use async_trait::async_trait;
use futures_util::StreamExt;
use http::{header, HeaderValue, Method};
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeMap;
use tee_miner_provider_api::{
    Body, Head, KeyOrigin, ModelEntry, Origins, Outcome, Parser, PluginError, Prepared, Profile,
    Progress, ProviderPlugin, Request, SecretRedactor, Session, Spend, StreamFormat,
};
use zeroize::Zeroizing;

pub struct Fixture;

#[async_trait]
impl ProviderPlugin for Fixture {
    fn name(&self) -> &'static str {
        "fixture"
    }

    // Only one stream format is defined (technical section 11.2); this fixture
    // never stalls or fails in its §18.7 test.
    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn probe_body(&self, messages: Value, limit: u32) -> Value {
        json!({"prompt": messages[0]["content"], "max_tokens": limit})
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        if profile.origins.len() == 1
            && profile.origins.contains_key("api")
            && profile.params == json!({})
        {
            Ok(())
        } else {
            Err("invalid fixture profile".into())
        }
    }

    async fn activate(
        &self,
        _: &Origins,
        _: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        if credential.is_empty() || HeaderValue::from_bytes(&credential).is_err() {
            return Err(PluginError::BadCredential("invalid fixture key".into()));
        }
        Ok(Session {
            key_origin: KeyOrigin::Operator,
            key_id: Some("fixture-key-id".into()),
            state: Box::new(credential),
        })
    }

    async fn prepare(
        &self,
        _: &Origins,
        _: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        _cache_long_s: u32,
        _operation: tee_miner_provider_api::OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let prompt = body["prompt"]
            .as_str()
            .ok_or_else(|| PluginError::BadRequest("fixture prompt required".into()))?;
        let key = session
            .state
            .downcast_ref::<Zeroizing<Vec<u8>>>()
            .ok_or_else(|| PluginError::BadCredential("invalid fixture session".into()))?;
        let mut authorization = Zeroizing::new(b"Bearer ".to_vec());
        authorization.extend_from_slice(key);
        let invalid = || PluginError::BadCredential("invalid fixture key".into());
        let authorization = HeaderValue::from_bytes(&authorization).map_err(|_| invalid())?;
        let decoder = SecretRedactor::new(key).ok_or_else(invalid)?;
        Ok(Prepared {
            request: Request {
                origin: "api".into(),
                subdomain: None,
                method: Method::POST,
                path: "/fixture/ndjson".into(),
                headers: vec![
                    (header::AUTHORIZATION, authorization),
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                ],
                body: serde_json::to_vec(&{
                    let mut request = json!({
                        "model": model.provider_model,
                        "prompt": prompt,
                        "stream": stream,
                    });
                    // The probe's output limit travels in this protocol's native field.
                    if let Some(limit) = body.get("max_tokens") {
                        request["max_tokens"] = limit.clone();
                    }
                    request
                })
                .map_err(|_| PluginError::BadRequest("invalid fixture request".into()))?,
            },
            stream,
            decoder: Some(Box::new(decoder)),
            parser: Box::new(NdjsonParser),
        })
    }

    async fn spend(
        &self,
        _: &Origins,
        _: &Profile,
        _: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        Ok(None)
    }
}

struct NdjsonParser;

fn empty_outcome() -> Outcome {
    Outcome {
        terminated: false,
        error: false,
        upstream_id: None,
        model_reported: None,
        usage: None,
        input_tokens: None,
        output_tokens: None,
        provenance: None,
        ..Outcome::default()
    }
}

#[async_trait]
impl Parser for NdjsonParser {
    async fn parse(
        &mut self,
        _: &Origins,
        _: &Session,
        _: &Head,
        mut body: Body,
        progress: &mut dyn Progress,
    ) -> Outcome {
        let mut outcome = empty_outcome();
        let mut bytes = Vec::new();
        // Lines are read as they arrive, so that the end of the protocol is
        // reported as soon as it is read (technical section 11.2).
        let mut read = 0;
        while let Some(chunk) = body.next().await {
            if bytes.len().saturating_add(chunk.len()) > 16 * 1024 * 1024 {
                return outcome;
            }
            bytes.extend_from_slice(&chunk);
            while let Some(end) = bytes[read..].iter().position(|byte| *byte == b'\n') {
                ndjson_line(&bytes[read..read + end], &mut outcome, progress);
                read += end + 1;
            }
        }
        // Every NDJSON record ends with a newline, including the final one.
        if read != bytes.len() {
            outcome.terminated = false;
            outcome.error = true;
        }
        outcome
    }
}

/// One line of the NDJSON protocol; a `completed` event ends the response.
fn ndjson_line(line: &[u8], outcome: &mut Outcome, progress: &mut dyn Progress) {
    let Ok(line) = std::str::from_utf8(line) else {
        outcome.error = true;
        return;
    };
    if line.trim().is_empty() {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        outcome.error = true;
        return;
    };
    if outcome.terminated {
        outcome.error = true;
        return;
    }
    match value["event"].as_str() {
        Some("delta") => progress.content(),
        Some("completed") => {
            let Ok(mut fields) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(line)
            else {
                outcome.error = true;
                return;
            };
            outcome.terminated = true;
            progress.terminated();
            outcome.upstream_id = value["id"].as_str().map(str::to_owned);
            outcome.model_reported = value["model"].as_str().map(str::to_owned);
            outcome.input_tokens = value["usage"]["input"].as_u64();
            // This protocol reports no cache reads (technical section 11.2, rule 7).
            outcome.cached_tokens = Some(0);
            outcome.output_tokens = value["usage"]["output"].as_u64();
            outcome.usage = fields.remove("usage");
        }
        _ => outcome.error = true,
    }
}

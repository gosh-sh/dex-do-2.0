// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{
    binding::{InvocationBinding, PublicSession},
    chutes_codec::{encrypt_nonstream, ResponseDecoder},
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http::{header, HeaderName, HeaderValue, Method};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tee_confidential_verify::{
    chutes_gpu_nonce, encode_chutes_capture, CaptureRoute, ChutesCapture, MAX_EVIDENCE_BYTES,
};
use tee_miner_provider_api::{
    endpoint::{canonical_endpoint, market_model, model_id},
    CacheWrites, Decoder, KeyOrigin, LiveConnection, ModelEntry, OperationHandle, Origins,
    PluginError, Prepared, Profile, ProviderPlugin, Qualified, QualifiedPreparation,
    QualifiedState, Request, SecretRedactor, Session, Spend, StreamFormat,
};
use tee_miner_provider_openai::chat_parser;
use zeroize::Zeroizing;

const NRAS_ORIGIN: &str = "https://nras.attestation.nvidia.com";
const NRAS_PATH: &str = "/v4/attest/gpu";
const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1_184;
// Match the pinned provider's wire-response and bounded decompression limits.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub const CHUTES_EXPORTER_LABEL: &[u8] = b"EXPORTER-gosh-sandbox-chutes";

/// Exact egress and metadata chosen by the measured release for this protocol.
pub struct ChutesCapturePlugin {
    pub api_endpoint: &'static str,
    pub control_origin: &'static str,
    pub route_id: &'static str,
    pub policy_digest: &'static str,
    pub nras_arch: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    base_url: String,
    api_key: Zeroizing<String>,
}

struct Working {
    authorization: HeaderValue,
    models: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Catalog {
    data: Vec<Model>,
}

#[derive(Deserialize)]
struct Model {
    id: String,
    chute_id: Option<String>,
}

#[derive(Deserialize)]
struct Discovery {
    instances: Vec<Instance>,
}

#[derive(Deserialize)]
struct Instance {
    instance_id: String,
    e2e_pubkey: String,
    nonces: Vec<Zeroizing<String>>,
}

struct Invocation {
    binding: InvocationBinding,
    instance: String,
    chute: String,
    key: [u8; ML_KEM_768_PUBLIC_KEY_BYTES],
    nonce: Option<Zeroizing<String>>,
}

struct InvocationResponse {
    encrypted: ResponseDecoder,
    credential: SecretRedactor,
    invocation_nonce: SecretRedactor,
}

impl Decoder for InvocationResponse {
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes> {
        self.encrypted.decode(chunk)
    }

    fn finish(&mut self) -> Result<Bytes> {
        let mut clear = self.encrypted.finish()?;
        for redactor in [&mut self.credential, &mut self.invocation_nonce] {
            let prefix = redactor.decode(clear)?;
            let tail = redactor.finish()?;
            clear = if tail.is_empty() {
                prefix
            } else {
                let mut complete = Vec::with_capacity(prefix.len() + tail.len());
                complete.extend_from_slice(&prefix);
                complete.extend_from_slice(&tail);
                Bytes::from(complete)
            };
        }
        Ok(clear)
    }

    fn content_type(&self, value: HeaderValue) -> Option<HeaderValue> {
        self.encrypted.content_type(value)
    }
}

#[derive(Deserialize)]
struct Evidence {
    instance_id: Option<String>,
    quote: String,
    certificate: String,
    gpu_evidence: Vec<Value>,
}

type Result<T> = std::result::Result<T, PluginError>;

fn unavailable() -> PluginError {
    PluginError::BadRequest("Chutes exact instance or GPU evidence unavailable".to_owned())
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn decode_public_key(encoded: &str) -> Result<[u8; ML_KEM_768_PUBLIC_KEY_BYTES]> {
    let key = STANDARD.decode(encoded).map_err(|_| unavailable())?;
    if STANDARD.encode(&key) != encoded {
        return Err(unavailable());
    }
    key.try_into().map_err(|_| unavailable())
}

async fn get<T: serde::de::DeserializeOwned>(
    connection: &mut LiveConnection,
    origin: &str,
    path: String,
    authorization: &HeaderValue,
) -> Result<T> {
    let (head, body) = connection
        .send_qualified(Request {
            origin: origin.to_owned(),
            subdomain: None,
            method: Method::GET,
            path,
            headers: vec![(header::AUTHORIZATION, authorization.clone())],
            body: Vec::new(),
        })
        .await?;
    let raw = crate::capture::collect_body(head, body, MAX_EVIDENCE_BYTES).await?;
    serde_json::from_slice(&raw).map_err(|_| unavailable())
}

#[async_trait]
impl ProviderPlugin for ChutesCapturePlugin {
    fn name(&self) -> &'static str {
        "chutes-attestation"
    }

    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn check_profile(&self, profile: &Profile) -> std::result::Result<(), String> {
        let api = profile.origins.get("api").map(String::as_str);
        let path = profile.params["base_path"].as_str();
        let valid = profile.id == self.api_endpoint
            && canonical_endpoint(self.api_endpoint)
            && canonical_endpoint(self.control_origin)
            && !self.control_origin["https://".len()..].contains('/')
            && api
                .zip(path)
                .is_some_and(|(api, path)| format!("{api}{path}") == self.api_endpoint)
            && profile.origins.get("control").map(String::as_str) == Some(self.control_origin)
            && profile.origins.get("nras").map(String::as_str) == Some(NRAS_ORIGIN)
            && profile.origins.len() == 3
            && matches!(self.nras_arch, "BLACKWELL" | "HOPPER")
            && !self.route_id.is_empty()
            && !self.policy_digest.is_empty()
            && profile.request_overrides.is_none();
        if !valid {
            return Err("Chutes requires admitted API, control and NRAS origins".to_owned());
        }
        Ok(())
    }

    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session> {
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        let credential: Credential = serde_json::from_slice(&credential)
            .map_err(|_| PluginError::BadCredential("invalid Chutes credential".to_owned()))?;
        if credential.base_url != self.api_endpoint || credential.api_key.is_empty() {
            return Err(PluginError::BadCredential(
                "credential does not grant this Chutes endpoint".to_owned(),
            ));
        }
        let mut bearer = Zeroizing::new(Vec::with_capacity(7 + credential.api_key.len()));
        bearer.extend_from_slice(b"Bearer ");
        bearer.extend_from_slice(credential.api_key.as_bytes());
        let mut authorization = HeaderValue::from_maybe_shared(Bytes::from_owner(bearer))
            .map_err(|_| PluginError::BadCredential("invalid Chutes API key".to_owned()))?;
        authorization.set_sensitive(true);
        let mut connection = net.connect_live("api", None, CHUTES_EXPORTER_LABEL).await?;
        let path = format!(
            "{}/models",
            profile.params["base_path"].as_str().unwrap_or_default()
        );
        let catalog: Catalog = get(&mut connection, "api", path, &authorization).await?;
        let mut models = BTreeMap::new();
        for model in catalog.data {
            if let Some(chute) = model.chute_id.filter(|id| valid_segment(id)) {
                if model_id(market_model(&model.id)) && models.insert(model.id, chute).is_some() {
                    return Err(unavailable());
                }
            }
        }
        Ok(Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Working {
                authorization,
                models,
            }),
        })
    }

    async fn prepare(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
        _model: &ModelEntry,
        _body: Value,
        _stream: bool,
        _cache_long_s: u32,
        _operation: OperationHandle,
    ) -> Result<Prepared> {
        // Preparation must consume the appraised instance key and a single
        // invocation nonce from a core-owned handle. An activated credential
        // session alone supplies neither.
        Err(PluginError::BadRequest(
            "Chutes protected instance dispatch is unavailable".to_owned(),
        ))
    }

    async fn spend(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
    ) -> Result<Option<Spend>> {
        Ok(None)
    }

    async fn qualify(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Result<Qualified> {
        self.qualify_with_state(net, profile, session, model, challenge)
            .await
            .map(|(qualified, _state)| qualified)
    }

    async fn qualify_with_state(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Result<(Qualified, Option<QualifiedState>)> {
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        let working = session
            .state
            .downcast_ref::<Working>()
            .ok_or_else(unavailable)?;
        if model.canonical != market_model(&model.provider_model) {
            return Err(unavailable());
        }
        let chute = working
            .models
            .get(&model.provider_model)
            .ok_or_else(unavailable)?;

        let mut connection = net
            .connect_live("control", None, CHUTES_EXPORTER_LABEL)
            .await?;
        let discovery: Discovery = get(
            &mut connection,
            "control",
            format!("/e2e/instances/{chute}"),
            &working.authorization,
        )
        .await?;
        let (instance, encoded_key, key, nonce) = discovery
            .instances
            .into_iter()
            .find_map(|mut instance| {
                if !valid_segment(&instance.instance_id) {
                    return None;
                }
                let key = decode_public_key(&instance.e2e_pubkey).ok()?;
                let index = instance.nonces.iter().position(|nonce| {
                    nonce.len() == 64 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
                })?;
                let nonce = instance.nonces.swap_remove(index);
                Some((instance.instance_id, instance.e2e_pubkey, key, nonce))
            })
            .ok_or_else(unavailable)?;
        let proof_nonce = chutes_gpu_nonce(challenge, &encoded_key).map_err(|_| unavailable())?;
        let evidence: Evidence = get(
            &mut connection,
            "control",
            format!(
                "/instances/{}/evidence?nonce={}",
                instance,
                hex::encode(challenge)
            ),
            &working.authorization,
        )
        .await?;
        if evidence
            .instance_id
            .as_deref()
            .is_some_and(|returned| returned != instance)
        {
            return Err(unavailable());
        }
        if evidence.gpu_evidence.is_empty()
            || evidence.gpu_evidence.iter().any(|gpu| {
                gpu.get("evidence")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
            })
        {
            return Err(unavailable());
        }
        let gpu_payload = serde_json::to_vec(&evidence.gpu_evidence).map_err(|_| unavailable())?;
        let (token, gpu_tokens) =
            nras(net, &evidence.gpu_evidence, &proof_nonce, self.nras_arch).await?;
        let evidence_endpoint = format!("{}/instances", self.control_origin);
        let evidence = encode_chutes_capture(
            &CaptureRoute {
                endpoint: self.api_endpoint,
                model: &model.canonical,
                evidence_endpoint: &evidence_endpoint,
                route_id: self.route_id,
                policy_digest: self.policy_digest,
            },
            challenge,
            ChutesCapture {
                chute_id: chute,
                instance_id: &instance,
                key_base64: &encoded_key,
                quote_base64: &evidence.quote,
                certificate_base64: &evidence.certificate,
                nras_arch: self.nras_arch,
                gpu_payload: &gpu_payload,
                nras_token: &token,
                nras_gpu_tokens: gpu_tokens,
            },
        )
        .map_err(|_| unavailable())?;
        if connection.peer_origin() != self.control_origin {
            return Err(unavailable());
        }
        let (binding, session_descriptor) = InvocationBinding::from_capture(
            profile,
            model,
            &connection,
            PublicSession {
                protocol: "chutes-e2ee-v1",
                instance: &instance,
                upstream_key: &key,
                challenge,
                evidence: &evidence,
            },
        )?;
        Ok((
            Qualified {
                connection,
                evidence,
                session_descriptor,
            },
            Some(Box::new(Invocation {
                binding,
                instance,
                chute: chute.clone(),
                key,
                nonce: Some(nonce),
            })),
        ))
    }

    async fn prepare_qualified(
        &self,
        _net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        qualification: QualifiedPreparation<'_>,
        mut body: Value,
        stream: bool,
        cache_long_s: u32,
        _operation: OperationHandle,
    ) -> Result<Prepared> {
        let QualifiedPreparation {
            state,
            session_sha256,
            instance_sha256,
            upstream_key,
        } = qualification;
        let state = state
            .and_then(|state| state.downcast_mut::<Invocation>())
            .ok_or_else(unavailable)?;
        let nonce = state.nonce.take().ok_or_else(unavailable)?;
        let working = session
            .state
            .downcast_ref::<Working>()
            .ok_or_else(unavailable)?;
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        if !state
            .binding
            .matches(profile, model, session_sha256, instance_sha256)
            || upstream_key != state.key.as_slice()
            || working.models.get(&model.provider_model) != Some(&state.chute)
            || profile.params["base_path"].as_str() != Some("/v1")
        {
            return Err(unavailable());
        }
        if stream {
            return Err(PluginError::BadRequest(
                "Chutes protected streaming requires ordered frame completeness".to_owned(),
            ));
        }
        let fields = body.as_object_mut().ok_or_else(unavailable)?;
        if fields
            .get("model")
            .is_some_and(|value| value.as_str() != Some(&model.provider_model))
        {
            return Err(unavailable());
        }
        fields.insert(
            "model".to_owned(),
            Value::String(model.provider_model.clone()),
        );
        fields.insert("n".to_owned(), Value::from(1));
        fields.remove("models");
        fields.remove("stream_options");

        let credential = working
            .authorization
            .as_bytes()
            .strip_prefix(b"Bearer ")
            .and_then(SecretRedactor::new)
            .ok_or_else(unavailable)?;
        let invocation_nonce = SecretRedactor::new(nonce.as_bytes()).ok_or_else(unavailable)?;
        let mut nonce =
            HeaderValue::from_maybe_shared(Bytes::from_owner(nonce)).map_err(|_| unavailable())?;
        nonce.set_sensitive(true);
        let writes = CacheWrites::new(&body, cache_long_s);
        let encrypted =
            encrypt_nonstream(&state.key, &body, MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES)?;
        Ok(Prepared {
            request: Request {
                origin: "control".to_owned(),
                subdomain: None,
                method: Method::POST,
                path: "/e2e/invoke".to_owned(),
                headers: vec![
                    (header::AUTHORIZATION, working.authorization.clone()),
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/octet-stream"),
                    ),
                    (
                        HeaderName::from_static("x-chute-id"),
                        HeaderValue::from_str(&state.chute).map_err(|_| unavailable())?,
                    ),
                    (
                        HeaderName::from_static("x-instance-id"),
                        HeaderValue::from_str(&state.instance).map_err(|_| unavailable())?,
                    ),
                    (HeaderName::from_static("x-e2e-nonce"), nonce),
                    (
                        HeaderName::from_static("x-e2e-stream"),
                        HeaderValue::from_static("false"),
                    ),
                    (
                        HeaderName::from_static("x-e2e-path"),
                        HeaderValue::from_static("/v1/chat/completions"),
                    ),
                ],
                body: encrypted.body,
            },
            stream: false,
            decoder: Some(Box::new(InvocationResponse {
                encrypted: encrypted.decoder,
                credential,
                invocation_nonce,
            })),
            parser: chat_parser(false, writes),
        })
    }
}

/// The pinned v4 response shape carries exactly an overall JWT followed by
/// the detached map. The pure appraiser verifies each returned signature.
async fn nras(
    net: &Origins,
    gpu: &[Value],
    nonce: &[u8; 32],
    arch: &str,
) -> Result<(String, BTreeMap<String, String>)> {
    let mut connection = net
        .connect_live("nras", None, CHUTES_EXPORTER_LABEL)
        .await?;
    let body = serde_json::to_vec(&json!({
        "nonce": hex::encode(nonce),
        "arch": arch,
        "evidence_list": gpu,
        "claims_version": "3.0"
    }))
    .map_err(|_| unavailable())?;
    let (head, body) = connection
        .send_qualified(Request {
            origin: "nras".to_owned(),
            subdomain: None,
            method: Method::POST,
            path: NRAS_PATH.to_owned(),
            headers: vec![(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            body,
        })
        .await?;
    let raw = crate::capture::collect_body(head, body, MAX_EVIDENCE_BYTES).await?;
    let ((name, token), detached): ((String, String), BTreeMap<String, String>) =
        serde_json::from_slice(&raw).map_err(|_| unavailable())?;
    if name != "JWT" || token.is_empty() || detached.is_empty() {
        return Err(unavailable());
    }
    Ok((token, detached))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chutes_codec::{open, seal, DecapsulationKey, REQUEST_INFO, RESPONSE_INFO};
    use ml_kem::{
        kem::{Encapsulate, Kem, KeyExport, TryKeyInit},
        MlKem768,
    };
    use sha2::{Digest, Sha256};
    use tee_miner_provider_api::{Head, ProviderError, SessionRef};

    struct Ignored;

    impl tee_miner_provider_api::Progress for Ignored {
        fn content(&mut self) {}
        fn provider_error(&mut self, _: ProviderError) {}
        fn terminated(&mut self) {}
    }

    #[tokio::test]
    async fn chutes_nonstream_response_reaches_the_openai_parser() {
        let plugin = ChutesCapturePlugin {
            api_endpoint: "https://api.provider.test/v1",
            control_origin: "https://control.provider.test",
            route_id: "test-route",
            policy_digest: "test-policy",
            nras_arch: "HOPPER",
        };
        let mut profile = tee_miner_provider_openai::profile(plugin.api_endpoint).unwrap();
        profile.origins.extend([
            ("control".to_owned(), plugin.control_origin.to_owned()),
            ("nras".to_owned(), NRAS_ORIGIN.to_owned()),
        ]);
        let net = Origins::new(&profile, [0; 32]).unwrap().without_pool();
        let model = ModelEntry {
            canonical: "model".to_owned(),
            provider_model: "model".to_owned(),
        };
        let session = Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Working {
                authorization: HeaderValue::from_static("Bearer fixture-key"),
                models: BTreeMap::from([(model.provider_model.clone(), "chute".to_owned())]),
            }),
        };
        let server_key = DecapsulationKey::from_seed([0x33; 64].into());
        let key: [u8; ML_KEM_768_PUBLIC_KEY_BYTES] = server_key
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap();
        let nonce = hex::encode([0x44; 32]);
        let mut invocation = Invocation {
            binding: InvocationBinding::new(&profile, &model, "instance", b"descriptor"),
            instance: "instance".to_owned(),
            chute: "chute".to_owned(),
            key,
            nonce: Some(Zeroizing::new(nonce.clone())),
        };
        let prepared = plugin
            .prepare_qualified(
                &net,
                &profile,
                &session,
                &model,
                QualifiedPreparation {
                    state: Some(&mut invocation),
                    session_sha256: &Sha256::digest(b"descriptor").into(),
                    instance_sha256: &Sha256::digest(b"instance").into(),
                    upstream_key: &key,
                },
                json!({"model":"model","messages":[{"role":"user","content":"hello"}]}),
                false,
                0,
                OperationHandle::new(
                    [2; 32],
                    SessionRef {
                        key_origin: KeyOrigin::Operator,
                        key_id: None,
                    },
                ),
            )
            .await
            .unwrap();
        assert!(!prepared.stream);

        // The instance opens the request and seals its response to the
        // request's one-use response key.
        let upstream = open(&prepared.request.body, &server_key, REQUEST_INFO, 4096).unwrap();
        let upstream: Value = serde_json::from_slice(&upstream).unwrap();
        let response_public = STANDARD
            .decode(upstream["e2e_response_pk"].as_str().unwrap())
            .unwrap();
        let (ciphertext, shared) =
            <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&response_public)
                .unwrap()
                .encapsulate();
        let response = format!(
            r#"{{"id":"completion","model":"model","choices":[{{"index":0,"message":{{"role":"assistant","content":"fixture-key {nonce}"}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":8,"completion_tokens":2}}}}"#
        );
        let wire = seal(
            response.as_bytes(),
            ciphertext.as_ref(),
            shared.as_ref(),
            [0x22; 12],
            RESPONSE_INFO,
        )
        .unwrap();

        let mut decoder = prepared.decoder.unwrap();
        assert!(decoder.decode(Bytes::from(wire)).unwrap().is_empty());
        let clear = decoder.finish().unwrap();
        let clear_text = std::str::from_utf8(&clear).unwrap();
        assert!(clear_text.contains(r#""content":"[REDACTED] [REDACTED]""#));
        assert!(!clear_text.contains("fixture-key") && !clear_text.contains(&nonce));

        let mut parser = prepared.parser;
        let outcome = parser
            .parse(
                &net,
                &session,
                &Head {
                    status: 200,
                    headers: http::HeaderMap::new(),
                    peer_certificate: Bytes::new(),
                },
                Box::pin(futures_util::stream::iter([clear])),
                &mut Ignored,
            )
            .await;
        assert!(outcome.terminated && !outcome.error && !outcome.malformed);
        assert_eq!(outcome.upstream_id.as_deref(), Some("completion"));
        assert_eq!(outcome.model_reported.as_deref(), Some("model"));
        assert_eq!(
            (outcome.input_tokens, outcome.output_tokens),
            (Some(8), Some(2))
        );
    }

    #[test]
    fn chutes_key_requires_padded_canonical_base64() {
        let public_key = [0x33; ML_KEM_768_PUBLIC_KEY_BYTES];
        let encoded = STANDARD.encode(public_key);
        assert_eq!(decode_public_key(&encoded).unwrap(), public_key);
        assert!(decode_public_key(encoded.trim_end_matches('=')).is_err());
        assert!(decode_public_key(&format!("{encoded}\n")).is_err());
        assert!(decode_public_key(&STANDARD.encode([0x33; 32])).is_err());
    }

    #[tokio::test]
    async fn chutes_wrong_binding_or_stream_consumes_the_nonce() {
        let plugin = ChutesCapturePlugin {
            api_endpoint: "https://api.provider.test/v1",
            control_origin: "https://control.provider.test",
            route_id: "test-route",
            policy_digest: "test-policy",
            nras_arch: "HOPPER",
        };
        let mut profile = tee_miner_provider_openai::profile(plugin.api_endpoint).unwrap();
        profile.origins.extend([
            ("control".to_owned(), plugin.control_origin.to_owned()),
            ("nras".to_owned(), NRAS_ORIGIN.to_owned()),
        ]);
        let mut changed_profile = profile.clone();
        changed_profile.data_policy = Some("no_retention".to_owned());
        let net = Origins::new(&profile, [0; 32]).unwrap().without_pool();
        let model = ModelEntry {
            canonical: "model".to_owned(),
            provider_model: "model".to_owned(),
        };
        let changed_model = ModelEntry {
            canonical: "other".to_owned(),
            provider_model: "other".to_owned(),
        };
        let session = Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Working {
                authorization: HeaderValue::from_static("Bearer fixture"),
                models: BTreeMap::from([(model.provider_model.clone(), "chute".to_owned())]),
            }),
        };
        let operation = OperationHandle::new(
            [2; 32],
            SessionRef {
                key_origin: KeyOrigin::Operator,
                key_id: None,
            },
        );
        let session_sha256 = Sha256::digest(b"descriptor").into();
        let instance_sha256 = Sha256::digest(b"instance").into();
        let key = [0x33; ML_KEM_768_PUBLIC_KEY_BYTES];
        let changed_key = [0x34; ML_KEM_768_PUBLIC_KEY_BYTES];
        for (
            offered_profile,
            offered_model,
            offered_session,
            offered_instance,
            offered_key,
            stream,
        ) in [
            (
                &profile,
                &model,
                &[0; 32],
                &instance_sha256,
                key.as_slice(),
                false,
            ),
            (
                &profile,
                &model,
                &session_sha256,
                &[0; 32],
                key.as_slice(),
                false,
            ),
            (
                &profile,
                &model,
                &session_sha256,
                &instance_sha256,
                changed_key.as_slice(),
                false,
            ),
            (
                &changed_profile,
                &model,
                &session_sha256,
                &instance_sha256,
                key.as_slice(),
                false,
            ),
            (
                &profile,
                &changed_model,
                &session_sha256,
                &instance_sha256,
                key.as_slice(),
                false,
            ),
            (
                &profile,
                &model,
                &session_sha256,
                &instance_sha256,
                key.as_slice(),
                true,
            ),
        ] {
            let mut invocation = Invocation {
                binding: InvocationBinding::new(&profile, &model, "instance", b"descriptor"),
                instance: "instance".to_owned(),
                chute: "chute".to_owned(),
                key,
                nonce: Some(Zeroizing::new(hex::encode([0x44; 32]))),
            };
            assert!(plugin
                .prepare_qualified(
                    &net,
                    offered_profile,
                    &session,
                    offered_model,
                    QualifiedPreparation {
                        state: Some(&mut invocation),
                        session_sha256: offered_session,
                        instance_sha256: offered_instance,
                        upstream_key: offered_key
                    },
                    json!({"model":"model"}),
                    stream,
                    0,
                    operation.clone(),
                )
                .await
                .is_err());
            assert!(invocation.nonce.is_none());
            assert!(plugin
                .prepare_qualified(
                    &net,
                    &profile,
                    &session,
                    &model,
                    QualifiedPreparation {
                        state: Some(&mut invocation),
                        session_sha256: &session_sha256,
                        instance_sha256: &instance_sha256,
                        upstream_key: &key
                    },
                    json!({"model":"model"}),
                    false,
                    0,
                    operation.clone(),
                )
                .await
                .is_err());
        }
    }
}

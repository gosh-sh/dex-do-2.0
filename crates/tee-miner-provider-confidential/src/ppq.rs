// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::binding::{InvocationBinding, PublicSession};
use async_trait::async_trait;
use http::Method;
use serde_json::Value;
use tee_confidential_verify::{encode_ppq_capture, CaptureRoute, MAX_EVIDENCE_BYTES};
use tee_miner_provider_api::{
    endpoint::{canonical_endpoint, market_model},
    ModelEntry, OperationHandle, Origins, PluginError, Prepared, Profile, ProviderPlugin,
    Qualified, QualifiedPreparation, QualifiedState, Request, Session, Spend, StreamFormat,
};
use tee_miner_provider_openai::{discovered, OpenAiCompatible};
use zeroize::Zeroizing;

pub const PPQ_EXPORTER_LABEL: &[u8] = b"EXPORTER-gosh-sandbox-ppq";

const DESTINATION_UNAVAILABLE: &str = "PPQ qualified enclave destination unavailable";
const RESPONSE_NONCE_UNAVAILABLE: &str =
    "PPQ EHBP requires the actual response nonce before body decoding";

struct Invocation {
    binding: InvocationBinding,
    key: Option<[u8; 32]>,
}

pub struct PpqCapturePlugin {
    pub evidence_endpoint: &'static str,
    pub enclave_domain: &'static str,
    pub route_id: &'static str,
    pub policy_digest: &'static str,
}

impl PpqCapturePlugin {
    fn api_profile(&self, profile: &Profile) -> Result<Profile, String> {
        let api = tee_miner_provider_openai::profile(&profile.id)?;
        let evidence = profile.origins.get("evidence").map(String::as_str);
        let enclave = format!("https://{}", self.enclave_domain);
        if profile.origins.len() != 3
            || api.origins.get("api") != profile.origins.get("api")
            || profile.origins.get("enclave") != Some(&enclave)
            || profile.request_overrides.is_some()
            || !canonical_endpoint(&enclave)
            || self.enclave_domain.contains(['/', ':'])
            || !canonical_endpoint(self.evidence_endpoint)
            || !evidence.is_some_and(|origin| {
                canonical_endpoint(origin)
                    && !origin["https://".len()..].contains('/')
                    && self
                        .evidence_endpoint
                        .strip_prefix(origin)
                        .is_some_and(|path| path.starts_with('/'))
            })
            || self.route_id.is_empty()
            || self.policy_digest.is_empty()
        {
            return Err(
                "PPQ requires exact admitted gateway, evidence and enclave origins".to_owned(),
            );
        }
        Ok(api)
    }
}

#[async_trait]
impl ProviderPlugin for PpqCapturePlugin {
    fn name(&self) -> &'static str {
        "ppq-ehbp-attestation"
    }

    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        self.api_profile(profile).map(|_| ())
    }

    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        let api = self.api_profile(profile).map_err(PluginError::BadRequest)?;
        OpenAiCompatible.activate(net, &api, credential).await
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
    ) -> Result<Prepared, PluginError> {
        Err(PluginError::BadRequest(
            "PPQ protected enclave and session proof unavailable".to_owned(),
        ))
    }

    async fn spend(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        Ok(None)
    }

    async fn qualify(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Result<Qualified, PluginError> {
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
    ) -> Result<(Qualified, Option<QualifiedState>), PluginError> {
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        if model.canonical != market_model(&model.provider_model)
            || !discovered(session).is_some_and(|models| models.contains_key(&model.provider_model))
        {
            return Err(PluginError::BadRequest("PPQ model unavailable".to_owned()));
        }
        let mut bundle_connection = net
            .connect_live("evidence", None, PPQ_EXPORTER_LABEL)
            .await?;
        let path = self
            .evidence_endpoint
            .strip_prefix(&profile.origins["evidence"])
            .ok_or_else(|| {
                PluginError::BadRequest("PPQ evidence endpoint unavailable".to_owned())
            })?;
        let (head, body) = bundle_connection
            .send_qualified(Request {
                origin: "evidence".to_owned(),
                subdomain: None,
                method: Method::GET,
                path: path.to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .await?;
        let bundle = crate::capture::collect_body(head, body, MAX_EVIDENCE_BYTES).await?;

        // This destination was admitted before any provider response. A
        // bundle's untrusted domain never chooses the host to dial.
        let enclave = net
            .connect_live("enclave", None, PPQ_EXPORTER_LABEL)
            .await?;
        let (evidence, key) = encode_ppq_capture(
            &CaptureRoute {
                endpoint: &profile.id,
                model: &model.canonical,
                evidence_endpoint: self.evidence_endpoint,
                route_id: self.route_id,
                policy_digest: self.policy_digest,
            },
            self.enclave_domain,
            enclave.peer_certificate(),
            &bundle,
        )
        .map_err(|_| {
            PluginError::Transport("PPQ bundle or live enclave key mismatch".to_owned())
        })?;
        let connection = net.connect_live("api", None, PPQ_EXPORTER_LABEL).await?;
        if connection.peer_origin() != profile.origins["api"] {
            return Err(PluginError::BadRequest(DESTINATION_UNAVAILABLE.to_owned()));
        }
        let (binding, session_descriptor) = InvocationBinding::from_capture(
            profile,
            model,
            &connection,
            PublicSession {
                protocol: "ppq-ehbp",
                // This is the protocol's candidate destination selector. The
                // appraiser still has to authenticate its live instance.
                instance: self.enclave_domain,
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
                key: Some(key),
            })),
        ))
    }

    async fn prepare_qualified(
        &self,
        _net: &Origins,
        profile: &Profile,
        _session: &Session,
        model: &ModelEntry,
        qualification: QualifiedPreparation<'_>,
        _body: Value,
        _stream: bool,
        _cache_long_s: u32,
        _operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let unavailable = || PluginError::BadRequest(DESTINATION_UNAVAILABLE.to_owned());
        let QualifiedPreparation {
            state,
            session_sha256,
            instance_sha256,
            upstream_key,
        } = qualification;
        let state = state
            .and_then(|state| state.downcast_mut::<Invocation>())
            .ok_or_else(unavailable)?;
        let key = state.key.take().ok_or_else(unavailable)?;
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        if !state
            .binding
            .matches(profile, model, session_sha256, instance_sha256)
            || upstream_key != key.as_slice()
        {
            return Err(unavailable());
        }

        // The gateway's actual response head supplies the EHBP nonce. The
        // decoder cannot read that head, so refuse before producing a request.
        Err(PluginError::BadRequest(
            RESPONSE_NONCE_UNAVAILABLE.to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use tee_miner_provider_api::{KeyOrigin, SessionRef};

    #[tokio::test]
    async fn ppq_checks_its_destination_and_refuses_before_encrypting_without_response_head() {
        let plugin = PpqCapturePlugin {
            evidence_endpoint: "https://evidence.provider.test/attest",
            enclave_domain: "enclave.provider.test",
            route_id: "test-route",
            policy_digest: "test-policy",
        };
        let mut profile =
            tee_miner_provider_openai::profile("https://api.provider.test/v1").unwrap();
        profile.origins.extend([
            (
                "evidence".to_owned(),
                "https://evidence.provider.test".to_owned(),
            ),
            (
                "enclave".to_owned(),
                "https://enclave.provider.test".to_owned(),
            ),
        ]);
        let net = Origins::new(&profile, [0; 32]).unwrap().without_pool();
        let model = ModelEntry {
            canonical: "private/model".to_owned(),
            provider_model: "private/model".to_owned(),
        };
        let session = Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(()),
        };
        let operation = OperationHandle::new(
            [2; 32],
            SessionRef {
                key_origin: KeyOrigin::Operator,
                key_id: None,
            },
        );
        let descriptor = b"exact fixture descriptor";
        let session_sha256 = Sha256::digest(descriptor).into();
        let instance_sha256 = Sha256::digest(plugin.enclave_domain.as_bytes()).into();
        let key = [0x33; 32];
        for (offered_session, offered_instance, offered_key, expected) in [
            (&[0; 32], &instance_sha256, &key, DESTINATION_UNAVAILABLE),
            (&session_sha256, &[0; 32], &key, DESTINATION_UNAVAILABLE),
            (
                &session_sha256,
                &instance_sha256,
                &[0x34; 32],
                DESTINATION_UNAVAILABLE,
            ),
            (
                &session_sha256,
                &instance_sha256,
                &key,
                RESPONSE_NONCE_UNAVAILABLE,
            ),
        ] {
            let mut invocation = Invocation {
                binding: InvocationBinding::new(
                    &profile,
                    &model,
                    plugin.enclave_domain,
                    descriptor,
                ),
                key: Some(key),
            };
            let refused = plugin
                .prepare_qualified(
                    &net,
                    &profile,
                    &session,
                    &model,
                    QualifiedPreparation {
                        state: Some(&mut invocation),
                        session_sha256: offered_session,
                        instance_sha256: offered_instance,
                        upstream_key: offered_key,
                    },
                    json!({"model":"private/model"}),
                    false,
                    0,
                    operation.clone(),
                )
                .await;
            assert!(matches!(refused, Err(PluginError::BadRequest(reason)) if reason == expected));
            assert!(invocation.key.is_none());
            let replay = plugin
                .prepare_qualified(
                    &net,
                    &profile,
                    &session,
                    &model,
                    QualifiedPreparation {
                        state: Some(&mut invocation),
                        session_sha256: &session_sha256,
                        instance_sha256: &instance_sha256,
                        upstream_key: &key,
                    },
                    json!({"model":"private/model"}),
                    true,
                    0,
                    operation.clone(),
                )
                .await;
            assert!(
                matches!(replay, Err(PluginError::BadRequest(reason)) if reason == DESTINATION_UNAVAILABLE)
            );
        }
    }
}

// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use async_trait::async_trait;
use http::Method;
use serde_json::Value;
use tee_confidential_verify::{encode_tinfoil_capture, CaptureRoute, MAX_EVIDENCE_BYTES};
use tee_miner_provider_api::{
    ModelEntry, OperationHandle, Origins, PluginError, Prepared, Profile, ProviderPlugin,
    Qualified, Request, Session, Spend, StreamFormat,
};
use tee_miner_provider_openai::{discovered, OpenAiCompatible};
use zeroize::Zeroizing;

const PATH: &str = "/.well-known/tinfoil-attestation";
pub const TINFOIL_EXPORTER_LABEL: &[u8] = b"EXPORTER-gosh-sandbox-tinfoil";

/// Public evidence capture on the exact API origin. The measured profile
/// supplies the capture identifier and the policy digest. No route is
/// registered merely by constructing this plugin.
pub struct TinfoilCapturePlugin {
    pub route_id: &'static str,
    pub policy_digest: &'static str,
}

#[async_trait]
impl ProviderPlugin for TinfoilCapturePlugin {
    fn name(&self) -> &'static str {
        "tinfoil-attestation"
    }

    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        OpenAiCompatible.check_profile(profile)?;
        let origin = &profile.origins["api"];
        let path = profile.params["base_path"].as_str().unwrap_or_default();
        if profile.id != format!("{origin}{path}")
            || self.route_id.is_empty()
            || self.policy_digest.is_empty()
        {
            return Err(
                "Tinfoil capture requires its exact endpoint and measured profile".to_owned(),
            );
        }
        Ok(())
    }

    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        OpenAiCompatible.activate(net, profile, credential).await
    }

    async fn prepare(
        &self,
        _net: &Origins,
        _profile: &Profile,
        _session: &Session,
        _model: &ModelEntry,
        _body: Value,
        _stream: bool,
        _operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        Err(PluginError::BadRequest(
            "Tinfoil protected model and backend evidence unavailable".to_owned(),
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

    fn probe_body(&self) -> Value {
        OpenAiCompatible.probe_body()
    }

    async fn qualify(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        _challenge: &[u8; 32],
    ) -> Result<Qualified, PluginError> {
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        if model.canonical != model.provider_model
            || !discovered(session).is_some_and(|models| models.contains_key(&model.provider_model))
        {
            return Err(PluginError::BadRequest(
                "Tinfoil model unavailable".to_owned(),
            ));
        }
        let mut connection = net
            .connect_live("api", None, TINFOIL_EXPORTER_LABEL)
            .await?;
        let (head, body) = connection
            .send_qualified(Request {
                origin: "api".to_owned(),
                subdomain: None,
                method: Method::GET,
                path: PATH.to_owned(),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .await?;
        let raw = crate::capture::collect_body(head, body, MAX_EVIDENCE_BYTES).await?;
        let evidence_endpoint = format!("{}{}", profile.origins["api"], PATH);
        let evidence = encode_tinfoil_capture(
            &CaptureRoute {
                endpoint: &profile.id,
                model: &model.canonical,
                evidence_endpoint: &evidence_endpoint,
                route_id: self.route_id,
                policy_digest: self.policy_digest,
            },
            connection.peer_certificate(),
            &raw,
        )
        .map_err(|_| PluginError::Transport("invalid Tinfoil evidence".to_owned()))?;
        Ok(Qualified {
            connection,
            evidence,
            session_descriptor: Vec::new(),
        })
    }
}

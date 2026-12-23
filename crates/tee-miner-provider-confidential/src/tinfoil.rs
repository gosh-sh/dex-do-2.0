//! X6: the measured Tinfoil router adapter (Providers §6). Ordinary
//! inference is the standard OpenAI-compatible protocol; qualification reads
//! the router's v3 attestation for the issued challenge and its model view on
//! one live TLS connection, which the core keeps for the private writes.

use async_trait::async_trait;
use http::Method;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tee_confidential_verify::{
    encode_tinfoil_capture, tinfoil_session_descriptor, MAX_EVIDENCE_BYTES,
    TINFOIL_ATTESTATION_PATH, TINFOIL_PLUGIN_RELEASE_ID, TINFOIL_PROXY_PATH,
};
use tee_miner_provider_api::{
    LiveConnection, ModelEntry, OperationHandle, Origins, PluginError, Prepared, Profile,
    ProviderPlugin, Qualified, QualifiedPreparation, QualifiedState, Request, Session, Spend,
    StreamFormat,
};
use tee_miner_provider_openai::{discovered, OpenAiCompatible};
use zeroize::Zeroizing;

pub const TINFOIL_EXPORTER_LABEL: &[u8] = b"EXPORTER-gosh-sandbox-tinfoil";

pub struct TinfoilRouter;

/// The qualified session this handle was established for.
struct Qualification {
    session_sha256: [u8; 32],
    model: String,
}

fn unavailable() -> PluginError {
    PluginError::BadRequest("Tinfoil qualification unavailable".to_owned())
}

async fn read(
    connection: &mut LiveConnection,
    path: String,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let (head, body) = connection
        .send_qualified(Request {
            origin: "api".to_owned(),
            subdomain: None,
            method: Method::GET,
            path,
            headers: Vec::new(),
            body: Vec::new(),
        })
        .await?;
    crate::capture::collect_body(head, body, MAX_EVIDENCE_BYTES).await
}

#[async_trait]
impl ProviderPlugin for TinfoilRouter {
    fn name(&self) -> &'static str {
        "tinfoil-router"
    }

    fn protected_release_id(&self) -> Option<[u8; 32]> {
        Some(TINFOIL_PLUGIN_RELEASE_ID)
    }

    fn stream_format(&self) -> StreamFormat {
        StreamFormat::OpenAiChatCompletions
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        OpenAiCompatible.check_profile(profile)?;
        let origin = &profile.origins["api"];
        let path = profile.params["base_path"].as_str().unwrap_or_default();
        if profile.id != format!("{origin}{path}") {
            return Err("Tinfoil requires its exact endpoint".to_owned());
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
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        OpenAiCompatible
            .prepare(net, profile, session, model, body, stream, operation)
            .await
    }

    async fn spend(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        OpenAiCompatible.spend(net, profile, session).await
    }

    fn probe_body(&self) -> Value {
        OpenAiCompatible.probe_body()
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
        if model.canonical != model.provider_model
            || !discovered(session).is_some_and(|models| models.contains_key(&model.provider_model))
        {
            return Err(unavailable());
        }
        let mut connection = net
            .connect_live("api", None, TINFOIL_EXPORTER_LABEL)
            .await?;
        let attestation = read(
            &mut connection,
            format!(
                "{TINFOIL_ATTESTATION_PATH}?nonce={}",
                hex::encode(challenge)
            ),
        )
        .await?;
        let proxy = read(&mut connection, TINFOIL_PROXY_PATH.to_owned()).await?;
        let invalid = |_| PluginError::Transport("invalid Tinfoil evidence".to_owned());
        let evidence = encode_tinfoil_capture(
            challenge,
            connection.peer_certificate(),
            &attestation,
            &proxy,
        )
        .map_err(invalid)?;
        let session_descriptor = tinfoil_session_descriptor(&evidence).map_err(invalid)?;
        let state = Qualification {
            session_sha256: Sha256::digest(&session_descriptor).into(),
            model: model.provider_model.clone(),
        };
        Ok((
            Qualified {
                connection,
                evidence,
                session_descriptor,
            },
            Some(Box::new(state)),
        ))
    }

    async fn prepare_qualified(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        qualification: QualifiedPreparation<'_>,
        body: Value,
        stream: bool,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        let state = qualification
            .state
            .and_then(|state| state.downcast_mut::<Qualification>())
            .ok_or_else(unavailable)?;
        if state.session_sha256 != *qualification.session_sha256
            || state.model != model.provider_model
            || model.canonical != model.provider_model
            || qualification.upstream_key.len() != 32
        {
            return Err(unavailable());
        }
        self.check_profile(profile)
            .map_err(PluginError::BadRequest)?;
        OpenAiCompatible
            .prepare(net, profile, session, model, body, stream, operation)
            .await
    }
}

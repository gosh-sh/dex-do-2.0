use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tee_miner_provider_api::{LiveConnection, ModelEntry, PluginError, Profile};

pub(crate) struct PublicSession<'a> {
    pub protocol: &'static str,
    pub instance: &'a str,
    pub upstream_key: &'a [u8],
    pub challenge: &'a [u8; 32],
    pub evidence: &'a [u8],
}

pub(crate) struct InvocationBinding {
    profile: Profile,
    model: String,
    session_sha256: [u8; 32],
    instance_sha256: [u8; 32],
}

impl InvocationBinding {
    pub(crate) fn from_capture(
        profile: &Profile,
        model: &ModelEntry,
        connection: &LiveConnection,
        session: PublicSession<'_>,
    ) -> Result<(Self, Vec<u8>), PluginError> {
        #[derive(Serialize)]
        struct Descriptor<'a> {
            protocol: &'a str,
            endpoint: &'a str,
            model: &'a str,
            origin: &'a str,
            instance: &'a str,
            upstream_key: String,
            challenge: String,
            evidence_sha256: String,
            exporter_sha256: String,
        }

        let descriptor = serde_json::to_vec(&Descriptor {
            protocol: session.protocol,
            endpoint: &profile.id,
            model: &model.provider_model,
            origin: connection.peer_origin(),
            instance: session.instance,
            upstream_key: STANDARD.encode(session.upstream_key),
            challenge: hex::encode(session.challenge),
            evidence_sha256: hex::encode(Sha256::digest(session.evidence)),
            exporter_sha256: hex::encode(Sha256::digest(connection.exporter())),
        })
        .map_err(|_| PluginError::BadRequest("invalid public session descriptor".to_owned()))?;
        Ok((
            Self::new(profile, model, session.instance, &descriptor),
            descriptor,
        ))
    }

    pub(crate) fn new(
        profile: &Profile,
        model: &ModelEntry,
        instance: &str,
        descriptor: &[u8],
    ) -> Self {
        Self {
            profile: profile.clone(),
            model: model.provider_model.clone(),
            session_sha256: Sha256::digest(descriptor).into(),
            instance_sha256: Sha256::digest(instance.as_bytes()).into(),
        }
    }

    pub(crate) fn matches(
        &self,
        profile: &Profile,
        model: &ModelEntry,
        session_sha256: &[u8; 32],
        instance_sha256: &[u8; 32],
    ) -> bool {
        self.session_sha256 == *session_sha256
            && self.instance_sha256 == *instance_sha256
            && self.model == model.canonical
            && self.model == model.provider_model
            && self.profile.id == profile.id
            && self.profile.origins == profile.origins
            && self.profile.params == profile.params
            && self.profile.region == profile.region
            && self.profile.data_policy == profile.data_policy
            && self.profile.request_overrides == profile.request_overrides
    }
}

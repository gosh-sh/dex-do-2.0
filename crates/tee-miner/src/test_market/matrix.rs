//! T §18.7 test harness. Every row uses the same dynamic grant and adapter as the miner.

use super::{Controller, Router, State, StatusCode};
use axum::{extract::Path, routing::post};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path as FilePath, PathBuf},
    sync::Arc,
};
use tee_miner_provider_api::endpoint::{canonical_endpoint, model_id};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    base_url: String,
    model: String,
    key_file: Option<PathBuf>,
    rotation_key_file: Option<PathBuf>,
    mock: Option<Mock>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mock {
    address: SocketAddr,
    ca: PathBuf,
}

pub(super) struct Matrix(Vec<Endpoint>);

impl Matrix {
    pub(super) fn read(path: &FilePath, live: bool) -> Result<Self, String> {
        let input = std::fs::read(path).map_err(|_| "cannot read endpoint matrix")?;
        let endpoints: Vec<Endpoint> =
            serde_json::from_slice(&input).map_err(|_| "invalid endpoint matrix")?;
        // The seller fixture's supported number of simultaneous test deals.
        if !(3..=1024).contains(&endpoints.len()) {
            return Err(
                "the matrix requires at least three endpoints within the seller test capacity"
                    .into(),
            );
        }
        let mut urls = BTreeSet::new();
        for endpoint in &endpoints {
            if !canonical_endpoint(&endpoint.base_url)
                || !model_id(&endpoint.model)
                || !urls.insert(&endpoint.base_url)
            {
                return Err("invalid or repeated endpoint or model".into());
            }
            match (
                &endpoint.mock,
                &endpoint.key_file,
                &endpoint.rotation_key_file,
            ) {
                (Some(mock), None, None) if !live && mock.address.ip().is_loopback() => {}
                (None, Some(key), Some(rotation)) if live && key != rotation => {
                    for path in [key, rotation] {
                        if !path.is_absolute()
                            || !std::fs::metadata(path)
                                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o077 == 0)
                        {
                            return Err("endpoint keys require distinct private local files".into());
                        }
                    }
                }
                _ => return Err("endpoint matrix mixes live credentials and test transport".into()),
            }
        }
        if live && !urls.iter().any(|url| url.as_str() == "https://api.x.ai/v1") {
            return Err("the real endpoint matrix must include direct xAI".into());
        }
        Ok(Self(endpoints))
    }

    pub(super) fn budget(&self) -> usize {
        // One probe and one customer request for each credential generation.
        4 * self.0.len()
    }

    pub(super) fn with_mocks(
        &self,
        mut client: reqwest::ClientBuilder,
    ) -> Result<reqwest::ClientBuilder, String> {
        let mut hosts = BTreeSet::new();
        for endpoint in &self.0 {
            let Some(mock) = &endpoint.mock else { continue };
            let url = reqwest::Url::parse(&endpoint.base_url).map_err(|_| "invalid mock URL")?;
            let host = url.host_str().ok_or("invalid mock host")?;
            if url.port().is_some() || !host.ends_with(".test") || !hosts.insert(host.to_owned()) {
                return Err("each matrix mock requires its own test DNS host".into());
            }
            let pem = std::fs::read(&mock.ca).map_err(|_| "cannot read mock CA")?;
            let ca = reqwest::Certificate::from_pem(&pem).map_err(|_| "invalid mock CA")?;
            client = client
                .tls_built_in_root_certs(false)
                .add_root_certificate(ca)
                .resolve(host, mock.address);
        }
        Ok(client)
    }

    pub(super) fn models(&self) -> BTreeMap<String, String> {
        self.0
            .iter()
            .map(|e| (e.base_url.clone(), e.model.clone()))
            .collect()
    }

    pub(super) fn description(&self) -> (Value, Vec<String>, Vec<String>) {
        let mut models = Vec::new();
        let mut providers = Vec::new();
        let mut document = Map::new();
        for endpoint in &self.0 {
            if !models.contains(&endpoint.model) {
                models.push(endpoint.model.clone());
            }
            providers.push(endpoint.base_url.clone());
            document.insert(
                endpoint.base_url.clone(),
                json!({"models":{
                    (&endpoint.model): {"provider_model": endpoint.model}
                }}),
            );
        }
        (json!({"profiles": document}), models, providers)
    }

    pub(super) fn pairs(&self) -> Value {
        json!(self
            .0
            .iter()
            .map(|e| json!({"base_url": e.base_url,"model":e.model}))
            .collect::<Vec<_>>())
    }

    pub(super) fn seller_pairs(&self) -> Map<String, Value> {
        let mut pairs = Map::<String, Value>::new();
        for endpoint in &self.0 {
            pairs
                .entry(endpoint.model.clone())
                .or_insert_with(|| json!({}))[&endpoint.base_url] = json!({"prices":[1_000_000,250_000,2_000_000],
                    "deals":1,"context_length":4096});
        }
        pairs
    }

    pub(super) async fn grant_all(&self, controller: &Controller) -> Result<(), String> {
        // T 10.9: the seller claims the first probes after socket startup.
        for (index, endpoint) in self.0.iter().enumerate() {
            let key = endpoint.key(index, 0)?;
            endpoint.grant(controller, Some(&key)).await?;
        }
        Ok(())
    }

    pub(super) fn router(self: &Arc<Self>, controller: Arc<Controller>) -> Router {
        Router::new()
            .route("/v1/test-market/endpoints/{index}/{action}", post(control))
            .with_state((self.clone(), controller))
    }
}

impl Endpoint {
    fn key(&self, index: usize, generation: usize) -> Result<Zeroizing<String>, String> {
        if self.mock.is_some() {
            return Ok(Zeroizing::new(format!("LOCAL_MATRIX_{index}_{generation}")));
        }
        let path = if generation == 0 {
            &self.key_file
        } else {
            &self.rotation_key_file
        };
        let mut key = Zeroizing::new(
            std::fs::read_to_string(path.as_ref().ok_or("missing endpoint key")?)
                .map_err(|_| "cannot open endpoint key")?,
        );
        let length = key.trim_end_matches(['\r', '\n']).len();
        key.truncate(length);
        if key.is_empty() || key.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err("invalid endpoint key file".into());
        }
        Ok(key)
    }

    async fn grant(&self, controller: &Controller, key: Option<&str>) -> Result<(), String> {
        let mut bytes = Zeroizing::new(
            format!("{{\"base_url\":\"{}\",\"api_key\":", self.base_url).into_bytes(),
        );
        serde_json::to_writer(&mut *bytes, &key).map_err(|_| "invalid endpoint grant")?;
        bytes.push(b'}');
        controller
            .secret("provider_credential", &self.base_url, &bytes)
            .await
    }
}

async fn control(
    State((matrix, controller)): State<(Arc<Matrix>, Arc<Controller>)>,
    Path((index, action)): Path<(usize, String)>,
) -> StatusCode {
    let Some(endpoint) = matrix.0.get(index) else {
        return StatusCode::NOT_FOUND;
    };
    let result: Result<(), String> = async {
        let status = controller.status().await?;
        if action == "rotate" {
            let old = status["profiles"][&endpoint.base_url]["probe"][&endpoint.model]
                ["request_id"]
                .as_str()
                .ok_or("initial endpoint probe missing")?;
            let key = endpoint.key(index, 1)?;
            if *key == *endpoint.key(index, 0)? {
                return Err("replacement endpoint key equals the original".into());
            }
            endpoint.grant(&controller, Some(&key)).await?;
            // T 10.9: retirement is immediate. The next seller status
            // read claims the replacement, as for the single-provider stand.
            let after = controller.status().await?;
            let probe = &after["profiles"][&endpoint.base_url]["probe"][&endpoint.model];
            if probe["request_id"].as_str() == Some(old) {
                return Err("retired endpoint probe is still active".into());
            }
            Ok(())
        } else if action == "revoke" {
            endpoint.grant(&controller, None).await?;
            if !controller.status().await?["profiles"][&endpoint.base_url].is_null() {
                return Err("revoked endpoint remained active".into());
            }
            Ok(())
        } else {
            Err("unknown matrix control".into())
        }
    }
    .await;
    if result.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    }
}

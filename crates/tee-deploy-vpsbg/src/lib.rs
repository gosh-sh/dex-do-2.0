//! Fixed-origin VPSBG console plugin for the deployment module.

use async_trait::async_trait;
use http::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    HeaderValue, Method,
};
use rand_core::{OsRng, RngCore};
use reqwest::Url;
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::json;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, MutexGuard};
use std::{collections::BTreeSet, fmt, net::IpAddr, time::Duration};
use tee_miner_provider_api::{
    daughter_locator, select_public_ip, ConsolePlugin, ConsoleResources, DeployFailure,
    DeployProgress, DeployStep, KeyOrigin, Machine, OrderLabel, Origins, PluginError, Profile,
    Request, Session,
};
use zeroize::Zeroizing;

const API_ORIGIN: &str = "https://api.vpsbg.eu";
/// The waits of a console inspection loop: the first inspection after the
/// request, then the interval between inspections.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Inspections {
    first: Duration,
    every: Duration,
}

impl Inspections {
    /// Technical sections 22 and 22.2: an order, a Measured Boot selection and
    /// a stop are first inspected 90 s after their request and then every five
    /// minutes, with no bound of their own.
    #[cfg_attr(all(feature = "test-fast-inspection", not(test)), allow(dead_code))]
    const CANON: Self = Self {
        first: Duration::from_secs(90),
        every: Duration::from_secs(300),
    };
    #[cfg(test)]
    const NOW: Self = Self {
        first: Duration::ZERO,
        every: Duration::ZERO,
    };
}

/// The schedule of every console inspection wait.
#[cfg(not(feature = "test-fast-inspection"))]
const INSPECTIONS: Inspections = Inspections::CANON;
/// Only the tests of the deployment module enable this feature, through their
/// dev-dependency, so that a real-clock test does not wait minutes for the
/// console; a release never does.
#[cfg(feature = "test-fast-inspection")]
const INSPECTIONS: Inspections = Inspections {
    first: Duration::from_millis(1),
    every: Duration::from_millis(1),
};
const IMAGE_BASENAME: &str = "miner.efi";

/// The compiled VPSBG console plugin; it has no mutable global state.
pub struct Vpsbg;

#[cfg(feature = "test-purchase-guard")]
mod purchase_guard;
#[cfg(feature = "test-purchase-guard")]
pub use purchase_guard::GuardedVpsbg;

struct Credential {
    token: Zeroizing<Vec<u8>>,
    default_plan: Option<Value>,
    #[cfg(feature = "test-purchase-guard")]
    guard: Option<purchase_guard::PurchaseGuard>,
}

#[async_trait]
impl ConsolePlugin for Vpsbg {
    fn name(&self) -> &'static str {
        "vpsbg"
    }

    /// The code that forms the plugin's console requests and reads their answers: this crate, the
    /// daughter seed and the HTTPS transport. `API.md` names the files.
    fn adapter(&self) -> &'static [u8] {
        concat!(
            include_str!("lib.rs"),
            include_str!("../../tee-miner-provider-api/src/daughter_locator.rs"),
            include_str!("../../tee-miner-provider-api/src/lib.rs"),
        )
        .as_bytes()
    }

    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        if profile.origins.len() != 1
            || profile.origins.get("api").map(String::as_str) != Some(API_ORIGIN)
        {
            return Err("VPSBG requires its exact pinned API origin".to_owned());
        }
        let params = profile
            .params
            .as_object()
            .ok_or_else(|| "VPSBG profile params must be an object".to_owned())?;
        if params.keys().any(|key| key != "plan") {
            return Err("VPSBG profile contains an unsupported parameter".to_owned());
        }
        let plan = params
            .get("plan")
            .ok_or_else(|| "VPSBG requires a default deployment plan".to_owned())?;
        let existing = existing_server(plan)
            .map_err(|_| "VPSBG default plan is invalid".to_owned())?
            .is_some();
        if existing && !cfg!(feature = "test-existing-machine") {
            return Err("VPSBG existing-machine default plans require test support".to_owned());
        }
        if !existing {
            validate_plan(plan).map_err(|_| "VPSBG default plan is invalid".to_owned())?;
        }
        Ok(())
    }

    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        self.check_profile(profile)
            .map_err(|_| bad_request("VPSBG profile is invalid"))?;
        if credential.is_empty()
            || !credential.iter().all(|byte| (32..127).contains(byte))
            || credential.iter().all(|byte| *byte == b' ')
        {
            return Err(PluginError::BadCredential(
                "API token is empty or contains invalid HTTP header characters".to_owned(),
            ));
        }
        let session = Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(Credential {
                token: credential,
                default_plan: profile.params.get("plan").cloned(),
                #[cfg(feature = "test-purchase-guard")]
                guard: None,
            }),
        };
        let tenant = Console::new(net, &session)?.tenant().await?;
        Ok((session, Some(tenant)))
    }

    async fn deploy(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
        label: OrderLabel<'_>,
        progress: &dyn DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        self.deploy_labeled(net, session, image, plan, label, progress, INSPECTIONS)
            .await
    }

    async fn check_reuse(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), PluginError> {
        let console = Console::new(net, session)?;
        let server = console.inspect(machine_id).await?;
        check_snp(&server)?;
        if lock_state(&server)? {
            return Err(invalid_response(
                "API server is still busy; it cannot be reused",
            ));
        }
        select_public_ip(addresses(&server)?)
            .ok_or_else(|| invalid_response("API server has no eligible public IP address"))?;
        Ok(())
    }

    async fn find(
        &self,
        net: &Origins,
        session: &Session,
        label: &str,
    ) -> Result<ConsoleResources, PluginError> {
        let hostname = order_hostname(label)?;
        let filename = order_image_name(label);
        let console = Console::new(net, session)?;
        let mut resources = ConsoleResources::default();
        for server in console.servers().await? {
            let id = positive_id(&server["id"])
                .ok_or_else(|| invalid_response("API server listing has an invalid ID"))?;
            let name = server["hostname"]
                .as_str()
                .ok_or_else(|| invalid_response("API server listing has an invalid hostname"))?;
            server["status"]
                .as_str()
                .ok_or_else(|| invalid_response("API server listing has an invalid status"))?;
            if name == hostname && !server_absent(&server) {
                if resources.machine_ids.contains(&id.to_string()) {
                    return Err(invalid_response(
                        "API server listing has a duplicate resource",
                    ));
                }
                resources.machine_ids.push(id.to_string());
            }
        }
        for image in console.images().await? {
            let id = positive_id(&image["id"])
                .ok_or_else(|| invalid_response("API image listing has an invalid ID"))?;
            let name = image["name"]
                .as_str()
                .ok_or_else(|| invalid_response("API image listing has an invalid name"))?;
            if name == filename {
                if resources.image_ids.contains(&id.to_string()) {
                    return Err(invalid_response(
                        "API image listing has a duplicate resource",
                    ));
                }
                resources.image_ids.push(id.to_string());
            }
        }
        Ok(resources)
    }

    async fn delete_machine(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), PluginError> {
        let id = identifier(machine_id)?;
        let console = Console::new(net, session)?;
        #[cfg(feature = "test-existing-machine")]
        if let Some(plan) = &console.credential.default_plan {
            if existing_server(plan)? == Some(id) {
                return Err(bad_request(
                    "the test profile's pinned default machine cannot be deleted",
                ));
            }
        }
        let server = match console.inspect(machine_id).await {
            Err(PluginError::Provider(404)) => return Ok(()),
            result => result.map_err(unconfirmed)?,
        };
        if server_absent(&server) {
            return Ok(());
        }
        let hostname = server["hostname"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| invalid_response("API server has no deletion-confirmation hostname"))?;
        let mut path = Url::parse(&format!("{API_ORIGIN}/v1/servers/{id}"))
            .map_err(|_| bad_request("API deletion target is invalid"))?;
        path.query_pairs_mut()
            .append_pair("reason", "Failed deployment cleanup")
            .append_pair("hostname", hostname);
        console
            .request(
                Method::DELETE,
                path.as_str()[API_ORIGIN.len()..].to_owned(),
                Vec::new(),
                None,
                &[204],
            )
            .await?;
        match console.inspect(machine_id).await {
            Err(PluginError::Provider(404)) => Ok(()),
            Ok(server) if server_absent(&server) => Ok(()),
            Ok(_) => Err(invalid_response(
                "API machine deletion is not yet confirmed",
            )),
            Err(error) => Err(unconfirmed(error)),
        }
    }

    async fn delete_image(
        &self,
        net: &Origins,
        session: &Session,
        image_id: &str,
    ) -> Result<(), PluginError> {
        let console = Console::new(net, session)?;
        let image_id = identifier(image_id)?;
        let images = console.images().await.map_err(unconfirmed)?;
        if !images
            .iter()
            .all(|image| positive_id(&image["id"]).is_some() && image["in_use"].is_boolean())
        {
            return Err(invalid_response(
                "API image listing contains a malformed record",
            ));
        }
        let mut matches = images
            .iter()
            .filter(|image| positive_id(&image["id"]) == Some(image_id));
        let Some(target) = matches.next() else {
            return Ok(());
        };
        if matches.next().is_some() || target["in_use"].as_bool() != Some(false) {
            return Err(invalid_response(
                "requested image is ambiguous or attached; deletion was not sent",
            ));
        }
        console
            .request(
                Method::DELETE,
                format!("/v1/measured-boot-images/{image_id}"),
                Vec::new(),
                None,
                &[204],
            )
            .await?;
        if console.image_present(image_id).await.map_err(unconfirmed)? {
            return Err(invalid_response("API image deletion is not yet confirmed"));
        }
        Ok(())
    }

    async fn inspect(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<Machine, PluginError> {
        let console = Console::new(net, session)?;
        let server = console.inspect(machine_id).await?;
        check_snp(&server)?;
        lock_state(&server)?;
        let address = select_public_ip(addresses(&server)?)
            .ok_or_else(|| invalid_response("API server has no eligible public IP address"))?
            .to_string();
        let running = running_state(&server)?;
        let image_id = match &server["state"]["measured_boot"]["kernel_image"] {
            Value::Null => None,
            image => Some(
                positive_id(&image["id"])
                    .ok_or_else(|| invalid_response("API boot image has no valid ID"))?
                    .to_string(),
            ),
        };
        Ok(Machine {
            machine_id: identifier(machine_id)?.to_string(),
            address,
            running,
            image_id,
        })
    }

    async fn stop_observed(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
        observer: &dyn DeployProgress,
    ) -> Result<(), PluginError> {
        let mut console = Console::new(net, session)?;
        console.observer = Some(observer);
        console.stop(machine_id, INSPECTIONS).await
    }

    async fn stop(
        &self,
        net: &Origins,
        session: &Session,
        machine_id: &str,
    ) -> Result<(), PluginError> {
        Console::new(net, session)?
            .stop(machine_id, INSPECTIONS)
            .await
    }
}

// A console account can serve several independent queues. Keep the
// reservation across every await, including cancellation during selection.
// Conservatively protect a matching name even across different accounts.
static UPLOADING: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Upload(String);

impl Upload {
    fn reserve(name: String) -> Self {
        UPLOADING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(name.clone());
        Self(name)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let mut names = UPLOADING.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = names.iter().position(|name| name == &self.0) {
            names.swap_remove(index);
        }
    }
}

impl Vpsbg {
    #[allow(clippy::too_many_arguments)]
    async fn deploy_labeled(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
        label: OrderLabel<'_>,
        progress: &dyn DeployProgress,
        wait: Inspections,
    ) -> Result<Machine, DeployFailure> {
        progress.record(DeployStep::Request, None, None);
        let hostname = order_hostname(label.digest).map_err(|error| DeployFailure {
            step: DeployStep::Request,
            error,
            machine_id: None,
            image_id: None,
        })?;
        let _upload = Upload::reserve(order_image_name(label.digest));
        self.deploy_workflow(
            net,
            session,
            image,
            plan,
            Some((&hostname, label)),
            Some(progress),
            wait,
        )
        .await
    }

    #[cfg(test)]
    async fn deploy_for_test(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
    ) -> Result<Machine, DeployFailure> {
        self.deploy_on_schedule_for_test(net, session, image, plan, Inspections::NOW)
            .await
    }

    #[cfg(test)]
    async fn deploy_on_schedule_for_test(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
        wait: Inspections,
    ) -> Result<Machine, DeployFailure> {
        self.deploy_workflow(net, session, image, plan, None, None, wait)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn deploy_workflow(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
        label: Option<(&str, OrderLabel<'_>)>,
        observer: Option<&dyn DeployProgress>,
        wait: Inspections,
    ) -> Result<Machine, DeployFailure> {
        let refused = |error| DeployFailure {
            step: DeployStep::Request,
            error,
            machine_id: None,
            image_id: None,
        };
        validate_image_length(image.len()).map_err(refused)?;
        let digest = hex::encode(Sha256::digest(image));
        let mut console = Console::new(net, session).map_err(refused)?;
        console.observer = observer;
        let deployed: Result<Machine, PluginError> = async {
            let plan = if plan.as_object().is_some_and(Map::is_empty) {
                console
                    .credential
                    .default_plan
                    .as_ref()
                    .ok_or_else(|| bad_request("VPSBG has no default deployment plan"))?
            } else {
                plan
            };
            let existing = existing_server(plan)?;
            let server = if let Some(server_id) = existing {
                let server = console.inspect(&server_id.to_string()).await?;
                check_snp(&server)?;
                if lock_state(&server)? {
                    return Err(invalid_response(
                        "API server is locked; deployment was refused",
                    ));
                }
                server
            } else {
                let plan = if plan.as_object().is_some_and(Map::is_empty) {
                    console
                        .credential
                        .default_plan
                        .as_ref()
                        .ok_or_else(|| bad_request("VPSBG has no default deployment plan"))?
                } else {
                    plan
                };
                let mut plan = plan.clone();
                if let Some((hostname, _)) = &label {
                    if let Some(object) = plan.as_object_mut() {
                        object.insert("name".to_owned(), json!(hostname));
                    }
                }
                console.create(&plan, wait).await?
            };
            let server_id = positive_id(&server["id"])
                .ok_or_else(|| invalid_response("API server record has no positive server ID"))?;
            let daughter = label.as_ref().and_then(|(hostname, order)| {
                order
                    .daughter_locator
                    .as_ref()
                    .map(|locator| (*hostname, locator))
            });
            if let Some((hostname, _)) = daughter {
                if console.pinned_server() != Some(server_id)
                    && server["hostname"].as_str() != Some(hostname)
                {
                    return Err(invalid_response(
                        "API daughter server has another order label",
                    ));
                }
            }
            let address = select_public_ip(addresses(&server)?)
                .ok_or_else(|| invalid_response("API server has no eligible public IP address"))?
                .to_string();
            console.check_deployment()?;
            console.set_step(DeployStep::Upload);
            console.set_machine(server_id);
            // Inspection and restart keep the disk. Only deployment can reinstall it.
            if existing.is_some() && daughter.is_none() {
                console
                    .reinstall(server_id, parse_ip(&address)?, None, wait)
                    .await?;
            }
            let basename = label.as_ref().map_or_else(
                || IMAGE_BASENAME.to_owned(),
                |(_, label)| order_image_name(label.digest),
            );
            // Free slots take the ordinary path, even if the listing is down.
            let receipt = match console.upload_bytes(image, &basename, &digest).await {
                Err(PluginError::Provider(422))
                    if label.is_some() && console.pinned_server() == Some(server_id) =>
                {
                    if !console.reclaim_order_images().await.unwrap_or(false) {
                        return Err(PluginError::Provider(422));
                    }
                    console.check_deployment()?;
                    console.upload_bytes(image, &basename, &digest).await?
                }
                result => result?,
            };
            let image_id = positive_id(&receipt["id"])
                .ok_or_else(|| invalid_response("API upload response has no positive image ID"))?;
            console.check_deployment()?;
            console.set_step(DeployStep::Start);
            if let Some((hostname, locator)) = daughter {
                console
                    .reinstall(
                        server_id,
                        parse_ip(&address)?,
                        // The order label of an ordered server; a pinned one keeps its own name.
                        Some((
                            server["hostname"].as_str().unwrap_or(hostname),
                            &daughter_locator::envelope(locator, server_id),
                        )),
                        wait,
                    )
                    .await?;
            }
            console.check_deployment()?;
            console
                .select(
                    &server_id.to_string(),
                    &image_id.to_string(),
                    &address,
                    wait,
                )
                .await?;
            Ok(Machine {
                machine_id: server_id.to_string(),
                address,
                running: true,
                image_id: Some(image_id.to_string()),
            })
        }
        .await;
        deployed.map_err(|error| {
            let progress = *console.progress();
            DeployFailure {
                step: progress.step,
                error,
                machine_id: progress.server_id.map(|id| id.to_string()),
                image_id: progress.image_id.map(|id| id.to_string()),
            }
        })
    }
}

// Callers validate the canonical label through order_hostname before using it.
// VPSBG preserves only the first 20 filename characters; no extension is sent.
fn order_image_name(label: &str) -> String {
    format!("o{}", &label[..19])
}

// Preserve the complete 256-bit order-label digest within the provider's
// 50-character hostname bound, including an alphabetic first character.
fn order_hostname(label: &str) -> Result<String, PluginError> {
    if label.len() != 64
        || !label
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(bad_request(
            "order label must be 64 lowercase hexadecimal characters",
        ));
    }
    let mut value = [0u8; 32];
    hex::decode_to_slice(label, &mut value).map_err(|_| bad_request("order label is invalid"))?;
    let mut name = [b'0'; 50];
    for digit in name[1..].iter_mut().rev() {
        let mut remainder = 0u16;
        for part in &mut value {
            let current = (remainder << 8) | u16::from(*part);
            *part = (current / 36) as u8;
            remainder = current % 36;
        }
        *digit = b"0123456789abcdefghijklmnopqrstuvwxyz"[usize::from(remainder)];
    }
    name[0] = b'a' + value[31];
    String::from_utf8(name.to_vec()).map_err(|_| bad_request("order label is invalid"))
}

struct Console<'a> {
    net: &'a Origins,
    credential: &'a Credential,
    progress: Mutex<Progress>,
    observer: Option<&'a dyn DeployProgress>,
}

/// The step a deployment reached and the IDs the console named for it, for
/// its failure (technical section 22.6).
#[derive(Clone, Copy)]
struct Progress {
    step: DeployStep,
    server_id: Option<u64>,
    image_id: Option<u64>,
}

impl<'a> Console<'a> {
    fn new(net: &'a Origins, session: &'a Session) -> Result<Self, PluginError> {
        let credential = session
            .state
            .downcast_ref::<Credential>()
            .ok_or_else(|| PluginError::BadCredential("VPSBG session is unavailable".to_owned()))?;
        Ok(Self {
            net,
            credential,
            observer: None,
            progress: Mutex::new(Progress {
                step: DeployStep::Request,
                server_id: None,
                image_id: None,
            }),
        })
    }

    /// Test builds: the existing server that the default plan pins.
    fn pinned_server(&self) -> Option<u64> {
        if !cfg!(feature = "test-existing-machine") {
            return None;
        }
        existing_server(self.credential.default_plan.as_ref()?)
            .ok()
            .flatten()
    }

    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Stop at a call boundary. An accepted server mutation can still be locked.
    fn check_deployment(&self) -> Result<(), PluginError> {
        if self.observer.is_some_and(|o| o.finish_requested()) {
            return Err(bad_request("deployment ended"));
        }
        Ok(())
    }

    fn accepted(&self) {
        if let Some(observer) = self.observer {
            observer.accepted();
        }
    }

    fn settled(&self) {
        if let Some(observer) = self.observer {
            observer.finished();
        }
    }

    fn report_progress(&self) {
        let progress = *self.progress();
        if let Some(observer) = self.observer {
            observer.record(
                progress.step,
                progress.server_id.map(|id| id.to_string()).as_deref(),
                progress.image_id.map(|id| id.to_string()).as_deref(),
            );
        }
    }
    fn set_step(&self, step: DeployStep) {
        self.progress().step = step;
        self.report_progress();
    }
    fn set_machine(&self, id: u64) {
        self.progress().server_id = Some(id);
        self.report_progress();
    }
    fn set_image(&self, id: u64) {
        self.progress().image_id = Some(id);
        self.report_progress();
    }
    async fn image_present(&self, id: u64) -> Result<bool, PluginError> {
        let mut present = false;
        for image in self.images().await? {
            let current = positive_id(&image["id"])
                .ok_or_else(|| invalid_response("API image listing has an invalid ID"))?;
            if current == id {
                if present {
                    return Err(invalid_response(
                        "API image listing has a duplicate resource",
                    ));
                }
                present = true;
            }
        }
        Ok(present)
    }

    async fn request(
        &self,
        method: Method,
        path: String,
        body: Vec<u8>,
        content_type: Option<&str>,
        statuses: &[u16],
    ) -> Result<Value, PluginError> {
        self.request_with_bootstrap(method, path, body, content_type, statuses, None)
            .await
    }

    async fn request_with_bootstrap(
        &self,
        method: Method,
        path: String,
        body: Vec<u8>,
        content_type: Option<&str>,
        statuses: &[u16],
        bootstrap: Option<&str>,
    ) -> Result<Value, PluginError> {
        let mut authorization = Zeroizing::new(Vec::with_capacity(7 + self.credential.token.len()));
        authorization.extend_from_slice(b"Bearer ");
        authorization.extend_from_slice(&self.credential.token);
        let mut authorization = HeaderValue::from_bytes(&authorization)
            .map_err(|_| PluginError::BadCredential("API token is invalid".to_owned()))?;
        authorization.set_sensitive(true);
        let mut headers = vec![
            (ACCEPT, HeaderValue::from_static("application/json")),
            (AUTHORIZATION, authorization),
        ];
        if let Some(content_type) = content_type {
            headers.push((
                CONTENT_TYPE,
                HeaderValue::from_str(content_type)
                    .map_err(|_| bad_request("API content type is invalid"))?,
            ));
        }
        #[cfg(feature = "test-purchase-guard")]
        let guarded = self
            .credential
            .guard
            .as_ref()
            .filter(|_| method != Method::GET);
        #[cfg(feature = "test-purchase-guard")]
        if let Some(guard) = guarded {
            guard.before(&method, &path, &body, content_type).await?;
        }
        #[cfg(feature = "test-purchase-guard")]
        let guard_target = (method.clone(), path.clone());
        if let Some(observer) = self.observer {
            if observer.finish_requested() {
                return Err(bad_request("deployment ended"));
            }
            observer.exchanging(true);
            if method != Method::GET {
                observer.changing();
            }
        }
        let response = self
            .net
            .send(Request {
                origin: "api".to_owned(),
                subdomain: None,
                method,
                path,
                headers,
                body,
            })
            .await;
        if let Some(observer) = self.observer {
            observer.exchanging(false);
        }
        #[cfg(feature = "test-purchase-guard")]
        if let Some(guard) = guarded {
            guard
                .after(
                    &guard_target.0,
                    &guard_target.1,
                    response.as_ref().ok().map(|(head, _)| head.status),
                    response.as_ref().ok().map(|(_, body)| body.as_ref()),
                    &self.credential.token,
                    bootstrap,
                )
                .await?;
        }
        let (head, body) = response?;
        if !statuses.contains(&head.status) {
            return Err(PluginError::Provider(head.status));
        }
        if head.status == 204 {
            return Ok(Value::Null);
        }
        let mut deserializer = serde_json::Deserializer::from_slice(&body);
        let mut value = StrictValue::deserialize(&mut deserializer)
            .map_err(|_| invalid_response("API returned invalid JSON"))?
            .0;
        deserializer
            .end()
            .map_err(|_| invalid_response("API returned invalid JSON"))?;
        let token = std::str::from_utf8(&self.credential.token)
            .map_err(|_| PluginError::BadCredential("API token is invalid".to_owned()))?;
        if let Some(password) = bootstrap {
            redact(&mut value, password);
        }
        redact(&mut value, token);
        Ok(value)
    }

    /// Canon change C5.11, GOSH Sandbox Security Protocol S8.3: the SHA-256 of the decimal
    /// account `id` that the API answers for this token. A token reads every server and image of
    /// its one account; the API has no token with a narrower read scope.
    async fn tenant(&self) -> Result<[u8; 32], PluginError> {
        let account = self
            .request(Method::GET, "/v1/user".to_owned(), Vec::new(), None, &[200])
            .await?;
        let id = positive_id(&account["id"])
            .ok_or_else(|| invalid_response("API account response has no positive ID"))?;
        Ok(Sha256::digest(id.to_string()).into())
    }

    // These private operations preserve the required operator-helper contract.
    async fn servers(&self) -> Result<Vec<Value>, PluginError> {
        self.collection("servers").await
    }

    async fn images(&self) -> Result<Vec<Value>, PluginError> {
        self.collection("measured-boot-images").await
    }

    async fn collection(&self, collection: &str) -> Result<Vec<Value>, PluginError> {
        let mut url = page_url(
            &format!("{API_ORIGIN}/v1/{collection}?per_page=50"),
            collection,
        )?;
        let mut visited = BTreeSet::new();
        let mut records = Vec::new();
        for _ in 0..100 {
            if !visited.insert(url.clone()) {
                return Err(invalid_response("API pagination repeated a page"));
            }
            let value = self
                .request(
                    Method::GET,
                    url[API_ORIGIN.len()..].to_owned(),
                    Vec::new(),
                    None,
                    &[200],
                )
                .await?;
            let (data, next) = match value {
                Value::Array(data) => (data, None),
                Value::Object(mut object) => {
                    let Some(Value::Array(data)) = object.remove("data") else {
                        return Err(invalid_response(
                            "API collection response has an invalid shape",
                        ));
                    };
                    let links = match object.remove("links") {
                        None => Map::new(),
                        Some(Value::Object(links)) => links,
                        _ => {
                            return Err(invalid_response(
                                "API pagination response has an invalid shape",
                            ));
                        }
                    };
                    let next = match links.get("next") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(next)) if !next.is_empty() => Some(next.clone()),
                        _ => {
                            return Err(invalid_response(
                                "API pagination response has an invalid next link",
                            ));
                        }
                    };
                    (data, next)
                }
                _ => {
                    return Err(invalid_response(
                        "API collection response has an invalid shape",
                    ));
                }
            };
            if !data.iter().all(Value::is_object) {
                return Err(invalid_response(
                    "API collection contains an invalid record",
                ));
            }
            records.extend(data);
            let Some(next) = next else { return Ok(records) };
            safe_link(&next)?;
            url = if next.contains("://") {
                page_url(&next, collection)?
            } else if next.starts_with("//") {
                page_url(&format!("https:{next}"), collection)?
            } else {
                let joined = Url::parse(&url)
                    .and_then(|url| url.join(&next))
                    .map_err(|_| invalid_response("invalid API pagination link"))?;
                page_url(joined.as_str(), collection)?
            };
        }
        Err(invalid_response("API pagination exceeded 100 pages"))
    }

    async fn inspect(&self, server_id: &str) -> Result<Value, PluginError> {
        let server_id = identifier(server_id)?;
        let value = self
            .request(
                Method::GET,
                format!("/v1/servers/{server_id}"),
                Vec::new(),
                None,
                &[200],
            )
            .await?;
        exact_server(&value, server_id)?;
        Ok(value)
    }

    async fn stop(&self, machine_id: &str, wait: Inspections) -> Result<(), PluginError> {
        let machine_id = identifier(machine_id)?;
        let current = self.inspect(&machine_id.to_string()).await?;
        if self.observer.is_some()
            && self.pinned_server() == Some(machine_id)
            && lock_state(&current)?
        {
            return Err(invalid_response("API server is locked; stop was not sent"));
        }
        if !running_state(&current)? {
            return self.detach_pinned(machine_id, wait).await;
        }
        let acknowledgement = self
            .request(
                Method::POST,
                format!("/v1/servers/{machine_id}/stop"),
                Vec::new(),
                None,
                &[200],
            )
            .await?;
        exact_server(&acknowledgement, machine_id)?;
        self.accepted();
        self.check_deployment()?;
        tokio::time::sleep(wait.first).await;
        // Technical section 22.2: inspected until stopped, with no bound of its
        // own; an inspection that gets no answer is repeated at the next one.
        loop {
            self.check_deployment()?;
            match self.inspect(&machine_id.to_string()).await {
                Err(error) if unanswered(&error) => {}
                current => {
                    let current = current?;
                    if !running_state(&current)?
                        && (self.observer.is_none()
                            || self.pinned_server() != Some(machine_id)
                            || !lock_state(&current)?)
                    {
                        self.settled();
                        return self.detach_pinned(machine_id, wait).await;
                    }
                }
            }
            tokio::time::sleep(wait.every).await;
        }
    }

    /// Test builds: detaches the boot image of the pinned server, which no deletion ends. An
    /// ordered server keeps its image until it is deleted.
    async fn detach_pinned(&self, server_id: u64, wait: Inspections) -> Result<(), PluginError> {
        if self.pinned_server() != Some(server_id) {
            return Ok(());
        }
        let mut sent = false;
        loop {
            self.check_deployment()?;
            match self.inspect(&server_id.to_string()).await {
                Err(error) if unanswered(&error) => {}
                current => {
                    let current = current?;
                    if !lock_state(&current)? {
                        if current["state"]["measured_boot"]["kernel_image"].is_null() {
                            self.settled();
                            return Ok(());
                        }
                        if !sent {
                            let result = self
                                .request(
                                    Method::POST,
                                    format!("/v1/servers/{server_id}/measured-boot"),
                                    br#"{"kernel_image_id":null}"#.to_vec(),
                                    Some("application/json"),
                                    &[200],
                                )
                                .await?;
                            exact_server(&result, server_id)?;
                            self.accepted();
                            self.check_deployment()?;
                            sent = true;
                            tokio::time::sleep(wait.first).await;
                            continue;
                        }
                    }
                }
            }
            tokio::time::sleep(wait.every).await;
        }
    }

    // Only a full account needs a slot. The snapshot also covers orders
    // whose workers have not started yet after a restart.
    async fn reclaim_order_images(&self) -> Result<bool, PluginError> {
        let images = self.images().await?;
        let mut seen = BTreeSet::new();
        let mut unused = Vec::new();
        for image in &images {
            let id = positive_id(&image["id"])
                .ok_or_else(|| invalid_response("invalid boot image ID"))?;
            if !seen.insert(id) {
                return Err(invalid_response("duplicate boot image ID"));
            }
            if let (Some(false), Some(name)) = (image["in_use"].as_bool(), image["name"].as_str()) {
                unused.push((id, name));
            }
        }
        let Some(labels) = self
            .observer
            .and_then(DeployProgress::reclaimable_order_labels)
        else {
            return Ok(false);
        };
        let eligible: BTreeSet<_> = labels
            .iter()
            .filter(|label| order_hostname(label).is_ok())
            .map(|label| order_image_name(label))
            .collect();
        for (id, name) in unused {
            if !eligible.contains(name)
                || UPLOADING
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|n| n == name)
            {
                continue;
            }
            self.check_deployment()?;
            self.request(
                Method::DELETE,
                format!("/v1/measured-boot-images/{id}"),
                Vec::new(),
                None,
                &[204],
            )
            .await?;
            return Ok(!self.image_present(id).await?);
        }
        Ok(false)
    }

    async fn upload_bytes(
        &self,
        image: &[u8],
        basename: &str,
        sha256: &str,
    ) -> Result<Value, PluginError> {
        validate_upload(image.len(), basename, sha256)?;
        let digest = hex::encode(Sha256::digest(image));
        if !digest.eq_ignore_ascii_case(sha256) {
            return Err(bad_request("UKI SHA-256 does not match"));
        }
        let mut random = [0; 24];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| invalid_response("could not create upload boundary"))?;
        let boundary = format!("tee-miner-{}", hex::encode(random));
        let prefix = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{basename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let suffix = format!("\r\n--{boundary}--\r\n");
        let mut body = Vec::with_capacity(prefix.len() + image.len() + suffix.len());
        body.extend_from_slice(prefix.as_bytes());
        body.extend_from_slice(image);
        body.extend_from_slice(suffix.as_bytes());
        let receipt = self
            .request(
                Method::POST,
                "/v1/measured-boot-images".to_owned(),
                body,
                Some(&format!("multipart/form-data; boundary={boundary}")),
                &[200, 201],
            )
            .await?;
        let id = positive_id(&receipt["id"])
            .ok_or_else(|| invalid_response("API upload response has no positive image ID"))?;
        self.set_image(id);
        self.settled();
        if receipt["size"].as_u64() != Some(image.len() as u64) {
            return Err(invalid_response(
                "API upload receipt size does not match the UKI",
            ));
        }
        Ok(json!({"id":id,"size":image.len(),"sha256":digest}))
    }

    async fn target(&self, server_id: u64, expected_ip: IpAddr) -> Result<Value, PluginError> {
        let current = self.inspect(&server_id.to_string()).await?;
        if !addresses(&current)?.contains(&expected_ip) {
            return Err(invalid_response(
                "API server does not retain the expected IP",
            ));
        }
        check_snp(&current)?;
        lock_state(&current)?;
        Ok(current)
    }

    /// Reinstall the server's own OS before selecting the measured image.
    /// Only a daughter needs a NoCloud seed. A miner always needs a clean disk.
    async fn reinstall(
        &self,
        server_id: u64,
        expected_ip: IpAddr,
        seed: Option<(&str, &str)>,
        wait: Inspections,
    ) -> Result<(), PluginError> {
        let envelope = seed.map_or("", |(_, data)| data);
        let wrong_label = |server: &Value| {
            seed.is_some_and(|(hostname, _)| server["hostname"].as_str() != Some(hostname))
        };
        let current = self.target(server_id, expected_ip).await?;
        if lock_state(&current)? || wrong_label(&current) {
            return Err(invalid_response(
                "API server is locked or has another order label",
            ));
        }
        let os_image = positive_id(&current["server_image"]["id"])
            .ok_or_else(|| invalid_response("API server has no current bootstrap OS image"))?;
        let digest = hex::encode(Sha256::digest(envelope.as_bytes()));
        let attached = |server: &Value| {
            let script = &server["startup_script"];
            script["exists"].as_bool() == Some(true)
                && script["type"].as_str() == Some("cloud_init")
                && script["bytes"].as_u64() == Some(envelope.len() as u64)
                && script["sha256"].as_str() == Some(digest.as_str())
        };
        if seed.is_some() && attached(&current) {
            return Ok(());
        }
        self.detach_pinned(server_id, wait).await?;
        self.check_deployment()?;
        let password = bootstrap_password()?;
        let mut request = json!({"image_id":os_image,"password":&*password});
        if seed.is_some() {
            request["user_data"] = json!(envelope);
        }
        let body = serde_json::to_vec(&request)
            .map_err(|_| bad_request("API reinstall request is invalid"))?;
        if let Some(Value::String(secret)) =
            request.as_object_mut().and_then(|o| o.remove("password"))
        {
            let _secret = Zeroizing::new(secret);
        }
        let receipt = self
            .request_with_bootstrap(
                Method::POST,
                format!("/v1/servers/{server_id}/reinstall"),
                body,
                Some("application/json"),
                &[200, 202],
                Some(&password),
            )
            .await?;
        exact_server(&receipt, server_id)?;
        self.accepted();
        self.check_deployment()?;

        tokio::time::sleep(wait.first).await;
        loop {
            self.check_deployment()?;
            let current = match self.target(server_id, expected_ip).await {
                Err(error) if unanswered(&error) => {
                    self.check_deployment()?;
                    tokio::time::sleep(wait.every).await;
                    continue;
                }
                current => current?,
            };
            if wrong_label(&current)
                || positive_id(&current["server_image"]["id"]) != Some(os_image)
            {
                return Err(invalid_response(
                    "API server changed its order label or bootstrap image",
                ));
            }
            if !lock_state(&current)? {
                if seed.is_none() {
                    self.settled();
                    return Ok(());
                }
                if current["state"]["cloud_init_installing"].as_bool() == Some(true) {
                    tokio::time::sleep(wait.every).await;
                    continue;
                }
                if attached(&current) {
                    self.settled();
                    return Ok(());
                }
                return Err(invalid_response(
                    "API does not confirm the exact daughter R2 seed",
                ));
            }
            tokio::time::sleep(wait.every).await;
        }
    }

    async fn select(
        &self,
        server_id: &str,
        image_id: &str,
        expected_ip: &str,
        wait: Inspections,
    ) -> Result<Value, PluginError> {
        let server_id = identifier(server_id)?;
        let image_id = identifier(image_id)?;
        let expected_ip = parse_ip(expected_ip)?;
        if lock_state(&self.target(server_id, expected_ip).await?)? {
            return Err(invalid_response(
                "API server is locked; selection was not sent",
            ));
        }
        self.check_deployment()?;
        let result = self
            .request(
                Method::POST,
                format!("/v1/servers/{server_id}/measured-boot"),
                serde_json::to_vec(&json!({"kernel_image_id":image_id}))
                    .map_err(|_| bad_request("API selection request is invalid"))?,
                Some("application/json"),
                &[200],
            )
            .await?;
        exact_server(&result, server_id)?;
        self.accepted();
        self.check_deployment()?;
        tokio::time::sleep(wait.first).await;
        // Technical section 22: inspected until the selection is up, with no
        // bound of its own and never reissued; an inspection that gets no
        // answer is repeated at the next one.
        loop {
            self.check_deployment()?;
            let current = match self.target(server_id, expected_ip).await {
                Err(error) if unanswered(&error) => {
                    tokio::time::sleep(wait.every).await;
                    continue;
                }
                current => current?,
            };
            let unlocked = !lock_state(&current)?;
            if unlocked {
                self.settled();
                // The selection has ended even if the cancelled guest already powered off.
                self.check_deployment()?;
            }
            if unlocked
                && current["state"]["running"].as_bool() == Some(true)
                && positive_id(&current["state"]["measured_boot"]["kernel_image"]["id"])
                    == Some(image_id)
            {
                return Ok(json!({"server_id":server_id,"image_id":image_id,
                    "status":"api-state-confirmed","attestation_verified":false}));
            }
            tokio::time::sleep(wait.every).await;
        }
    }

    #[cfg(test)]
    async fn delete_image(&self, image_id: &str) -> Result<Value, PluginError> {
        let image_id = identifier(image_id)?;
        let images = self.images().await?;
        if !images
            .iter()
            .all(|image| positive_id(&image["id"]).is_some() && image["in_use"].is_boolean())
        {
            return Err(invalid_response(
                "API image listing contains a malformed record",
            ));
        }
        let mut matches = images
            .iter()
            .filter(|image| positive_id(&image["id"]) == Some(image_id));
        let target = matches.next();
        if target.is_none_or(|image| image["in_use"].as_bool() != Some(false))
            || matches.next().is_some()
        {
            return Err(invalid_response(
                "requested image is missing, ambiguous or attached; deletion was not sent",
            ));
        }
        self.request(
            Method::DELETE,
            format!("/v1/measured-boot-images/{image_id}"),
            Vec::new(),
            None,
            &[204],
        )
        .await?;
        Ok(json!({"id":image_id,"deleted":true}))
    }

    async fn plans(&self) -> Result<Vec<Value>, PluginError> {
        let value = self
            .request(
                Method::GET,
                "/v1/servers/plans".to_owned(),
                Vec::new(),
                None,
                &[200],
            )
            .await?;
        let plans = value["data"]
            .as_array()
            .filter(|data| data.iter().all(Value::is_object))
            .ok_or_else(|| invalid_response("API plans response has an invalid shape"))?;
        Ok(plans.clone())
    }

    async fn create(&self, plan: &Value, wait: Inspections) -> Result<Value, PluginError> {
        validate_plan(plan)?;
        let plans = self.plans().await?;
        if !plans
            .iter()
            .all(|entry| entry["key"].as_str().is_some_and(|key| !key.is_empty()))
        {
            return Err(invalid_response(
                "API plan listing contains a malformed record",
            ));
        }
        let mut matches = plans.iter().filter(|entry| entry["key"] == plan["plan"]);
        let chosen = matches.next();
        if chosen.is_none()
            || matches.next().is_some()
            || chosen.is_some_and(|entry| {
                entry
                    .get("available")
                    .is_some_and(|value| value.as_bool() != Some(true))
            })
        {
            return Err(bad_request(
                "requested plan is unavailable or ambiguous; creation was not sent",
            ));
        }
        let mut request = plan
            .as_object()
            .cloned()
            .ok_or_else(|| bad_request("deployment plan is invalid"))?;
        request.insert("amd_sev_level".to_owned(), json!(3));
        let password = bootstrap_password()?;
        request.insert("password".to_owned(), json!(&*password));
        let body =
            serde_json::to_vec(&request).map_err(|_| bad_request("deployment plan is invalid"))?;
        if let Some(Value::String(secret)) = request.remove("password") {
            let _secret = Zeroizing::new(secret);
        }
        self.check_deployment()?;
        self.set_step(DeployStep::Order);
        let result = self
            .request_with_bootstrap(
                Method::POST,
                "/v1/servers".to_owned(),
                body,
                Some("application/json"),
                &[201, 202],
                Some(&password),
            )
            .await?;
        let created = result["data"]
            .as_array()
            .filter(|servers| servers.len() == 1)
            .and_then(|servers| servers.first())
            .ok_or_else(|| invalid_response("API create receipt must contain one server"))?;
        let server_id = positive_id(&created["id"])
            .ok_or_else(|| invalid_response("API create receipt has no positive server ID"))?;
        self.set_machine(server_id);
        self.accepted();
        self.check_deployment()?;
        let mut observed_ips = None;
        let mut observed_snp = false;
        observe_create(created, &mut observed_ips, &mut observed_snp, false)?;
        tokio::time::sleep(wait.first).await;
        // Technical section 22: the order is inspected until the machine is up and
        // never reissued; only a refusal or a failed order ends it, and an
        // inspection that gets no answer is repeated at the next one.
        loop {
            self.check_deployment()?;
            let mut current = match self.inspect(&server_id.to_string()).await {
                Err(error) if unanswered(&error) => {
                    tokio::time::sleep(wait.every).await;
                    continue;
                }
                result => result?,
            };
            redact(&mut current, &password);
            let status = current["status"]
                .as_str()
                .ok_or_else(|| invalid_response("API server status is invalid"))?;
            let active = status == "active";
            if !matches!(status, "active" | "processing") {
                return Err(invalid_response(
                    "API server did not enter an active provisioning state",
                ));
            }
            let complete = observe_create(&current, &mut observed_ips, &mut observed_snp, active)?;
            if active && complete && !lock_state(&current)? {
                self.settled();
                return Ok(current);
            }
            tokio::time::sleep(wait.every).await;
        }
    }
}

// Rejection sampling avoids modulo bias; retry the entire password until every
// required character class is present. The credential belongs to this order only.
fn bootstrap_password() -> Result<Zeroizing<String>, PluginError> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    loop {
        let mut password = Zeroizing::new(String::with_capacity(32));
        while password.len() < 32 {
            let mut random = Zeroizing::new([0u8; 32]);
            OsRng
                .try_fill_bytes(random.as_mut())
                .map_err(|_| invalid_response("bootstrap credential randomness is unavailable"))?;
            for byte in random.iter().copied().filter(|byte| *byte < 248) {
                password.push(ALPHABET[usize::from(byte) % ALPHABET.len()] as char);
                if password.len() == 32 {
                    break;
                }
            }
        }
        if password.bytes().any(|byte| byte.is_ascii_uppercase())
            && password.bytes().any(|byte| byte.is_ascii_lowercase())
            && password.bytes().any(|byte| byte.is_ascii_digit())
        {
            return Ok(password);
        }
    }
}

fn validate_upload(image_len: usize, basename: &str, sha256: &str) -> Result<(), PluginError> {
    validate_image_length(image_len)?;
    if basename.is_empty()
        || matches!(basename, "." | "..")
        || !basename
            .bytes()
            .all(|byte| (32..127).contains(&byte) && !matches!(byte, b'\\' | b'"' | b'/'))
    {
        return Err(bad_request("UKI basename is unsafe for multipart upload"));
    }
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bad_request("upload requires a 64-character SHA-256 digest"));
    }
    Ok(())
}

fn validate_image_length(image_len: usize) -> Result<(), PluginError> {
    if image_len == 0 {
        return Err(bad_request("UKI must be nonempty"));
    }
    Ok(())
}

fn validate_plan(plan: &Value) -> Result<(), PluginError> {
    let Some(plan) = plan.as_object() else {
        return Err(bad_request("deployment plan must be an object"));
    };
    if plan.len() != 4
        || plan
            .keys()
            .any(|key| !matches!(key.as_str(), "name" | "plan" | "billing_cycle" | "image_id"))
    {
        return Err(bad_request(
            "deployment plan contains unsupported or missing fields",
        ));
    }
    let valid_name = plan["name"].as_str().is_some_and(|name| {
        (3..=50).contains(&name.chars().count())
            && name.bytes().all(|byte| (32..127).contains(&byte))
    });
    if !valid_name
        || !plan["plan"]
            .as_str()
            .is_some_and(|key| !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_graphic()))
        || !matches!(
            plan["billing_cycle"].as_str(),
            Some("1" | "3" | "6" | "12" | "24")
        )
        || positive_id(&plan["image_id"]).is_none()
    {
        return Err(bad_request("deployment plan fields are invalid"));
    }
    Ok(())
}

/// The ID of the existing machine of the account that a plan of exactly
/// `{"server_id":<positive integer>}` names; `None` for an ordering plan.
fn existing_server(plan: &Value) -> Result<Option<u64>, PluginError> {
    let Some(server_id) = plan.get("server_id") else {
        return Ok(None);
    };
    match positive_id(server_id) {
        Some(server_id) if plan.as_object().is_some_and(|plan| plan.len() == 1) => {
            Ok(Some(server_id))
        }
        _ => Err(bad_request(
            "an existing-machine plan must be exactly one positive integer server_id",
        )),
    }
}

fn observe_create(
    server: &Value,
    observed_ips: &mut Option<BTreeSet<IpAddr>>,
    observed_snp: &mut bool,
    active: bool,
) -> Result<bool, PluginError> {
    let ips = match server.get("ip_addresses") {
        Some(Value::Array(values)) if !values.is_empty() => Some(addresses(server)?),
        None | Some(Value::Null) if observed_ips.is_none() && !active => None,
        Some(Value::Array(values)) if values.is_empty() && observed_ips.is_none() && !active => {
            None
        }
        _ => return Err(invalid_response("API server IP records are invalid")),
    };
    if let Some(ips) = ips.as_ref() {
        if observed_ips
            .as_ref()
            .is_some_and(|previous| previous != ips)
        {
            return Err(invalid_response(
                "API server changed its observed IP identity",
            ));
        }
        *observed_ips = Some(ips.clone());
    }
    let snp = match server.get("state") {
        Some(Value::Object(state)) if state.contains_key("amd_sev_level") => {
            check_snp(server)?;
            true
        }
        None | Some(Value::Null) if !*observed_snp && !active => false,
        Some(Value::Object(_)) if !*observed_snp && !active => false,
        _ => {
            return Err(invalid_response(
                "API server is not in the required SNP state",
            ));
        }
    };
    *observed_snp |= snp;
    let lock = match server.get("locked") {
        Some(Value::Bool(value)) => Some(*value),
        None if !active => None,
        _ => return Err(invalid_response("API server lock state is invalid")),
    };
    Ok(ips.is_some() && snp && lock.is_some())
}

fn positive_id(value: &Value) -> Option<u64> {
    value.as_u64().filter(|id| *id > 0)
}

fn identifier(value: &str) -> Result<u64, PluginError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad_request("identifiers must be positive integers"));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| bad_request("identifiers must be positive integers"))
}

fn server_absent(server: &Value) -> bool {
    server["status"].as_str() == Some("terminated")
        && server["delete_pending"].as_bool() == Some(false)
}

fn exact_server(value: &Value, server_id: u64) -> Result<(), PluginError> {
    if !value.is_object() || positive_id(&value["id"]) != Some(server_id) {
        return Err(invalid_response(
            "API server identity does not match the requested target",
        ));
    }
    Ok(())
}

fn addresses(server: &Value) -> Result<BTreeSet<IpAddr>, PluginError> {
    let values = server["ip_addresses"]
        .as_array()
        .ok_or_else(|| invalid_response("API server IP records are invalid"))?;
    if values.is_empty() {
        return Err(invalid_response("API server has no IP address"));
    }
    values
        .iter()
        .map(|record| {
            record
                .as_object()
                .and_then(|record| record.get("ip_address"))
                .and_then(Value::as_str)
                .and_then(|value| value.parse::<IpAddr>().ok())
                .ok_or_else(|| invalid_response("API server IP records are invalid"))
        })
        .collect()
}

fn parse_ip(value: &str) -> Result<IpAddr, PluginError> {
    value
        .parse()
        .map_err(|_| bad_request("expected a valid IP address"))
}

fn check_snp(server: &Value) -> Result<(), PluginError> {
    if server["state"]["amd_sev_level"].as_u64() != Some(3) {
        return Err(invalid_response(
            "API server is not in the required SNP state",
        ));
    }
    Ok(())
}

fn lock_state(server: &Value) -> Result<bool, PluginError> {
    server["locked"]
        .as_bool()
        .ok_or_else(|| invalid_response("API server lock state is invalid"))
}

fn running_state(server: &Value) -> Result<bool, PluginError> {
    server["state"]["running"]
        .as_bool()
        .ok_or_else(|| invalid_response("API server running state is invalid"))
}

/// A console request that got no answer: it timed out or its transport failed.
fn unanswered(error: &PluginError) -> bool {
    matches!(error, PluginError::Timeout)
        || matches!(error, PluginError::Transport(message) if message == "provider transport failed")
}

fn safe_link(value: &str) -> Result<(), PluginError> {
    if value
        .bytes()
        .any(|byte| byte <= 32 || byte == 127 || byte == b'#')
    {
        return Err(invalid_response("unsafe API pagination link"));
    }
    Ok(())
}

fn page_url(value: &str, collection: &str) -> Result<String, PluginError> {
    safe_link(value)?;
    let (scheme, rest) = value
        .split_once("://")
        .ok_or_else(|| invalid_response("invalid API pagination link"))?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let remainder = &rest[end..];
    let path = remainder.split('?').next().unwrap_or("");
    if !scheme.eq_ignore_ascii_case("https")
        || !(authority.eq_ignore_ascii_case("api.vpsbg.eu")
            || authority.eq_ignore_ascii_case("api.vpsbg.eu:443"))
        || path != format!("/v1/{collection}")
    {
        return Err(invalid_response(
            "pagination left the pinned API collection",
        ));
    }
    let mut url = Url::parse(value).map_err(|_| invalid_response("invalid API pagination link"))?;
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let sizes: Vec<&str> = pairs
        .iter()
        .filter(|(key, _)| key == "per_page")
        .map(|(_, value)| value.as_str())
        .collect();
    if sizes.len() > 1 {
        return Err(invalid_response("ambiguous pagination page size"));
    }
    if let Some(size) = sizes.first() {
        if size.is_empty()
            || !size.bytes().all(|byte| byte.is_ascii_digit())
            || !size
                .parse::<u64>()
                .is_ok_and(|size| (1..=50).contains(&size))
        {
            return Err(invalid_response("unsafe pagination page size"));
        }
    } else {
        pairs.push(("per_page".to_owned(), "50".to_owned()));
    }
    pairs.sort();
    url.set_query(None);
    url.query_pairs_mut().extend_pairs(pairs);
    Ok(url.to_string())
}

fn redact(value: &mut Value, token: &str) {
    match value {
        Value::String(value) if value.contains(token) => {
            let original = Zeroizing::new(std::mem::take(value));
            *value = original.replace(token, "[REDACTED]");
        }
        Value::Array(values) => values.iter_mut().for_each(|value| redact(value, token)),
        Value::Object(values) => {
            for (key, mut value) in std::mem::take(values) {
                let key = if key.contains(token) {
                    Zeroizing::new(key).replace(token, "[REDACTED]")
                } else {
                    key
                };
                redact(&mut value, token);
                values.insert(key, value);
            }
        }
        _ => {}
    }
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("strict JSON")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(|value| StrictValue(Value::Number(value)))
                    .ok_or_else(|| E::custom("nonfinite JSON number"))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(value.into()))
            }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<StrictValue>()? {
                    values.push(value.0);
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, value)) = map.next_entry::<String, StrictValue>()? {
                    if values.insert(key, value.0).is_some() {
                        return Err(de::Error::custom("duplicate JSON field"));
                    }
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

fn bad_request(message: &str) -> PluginError {
    PluginError::BadRequest(message.to_owned())
}
fn invalid_response(message: &str) -> PluginError {
    PluginError::Transport(message.to_owned())
}
/// A refused read around a deletion is no answer to the deletion.
fn unconfirmed(error: PluginError) -> PluginError {
    match error {
        PluginError::Provider(status) => {
            invalid_response(&format!("API read answered HTTP {status}"))
        }
        error => error,
    }
}

#[cfg(test)]
mod tests;

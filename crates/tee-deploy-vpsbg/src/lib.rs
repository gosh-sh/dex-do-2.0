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
    daughter_locator, room::Room, select_public_ip, ConsolePlugin, ConsoleResources, DeployFailure,
    DeployProgress, DeployStep, KeyOrigin, Machine, OrderLabel, Origins, PluginError, Profile,
    Request, Session,
};
use zeroize::Zeroizing;

// A plugin call may return to the order worker for its next inspection. Keep the
// console's instruction with that future, even when several queues share a thread.
tokio::task_local! {
    static RETRY_AFTER: std::cell::Cell<Option<tokio::time::Instant>>;
}

pub async fn with_retry_after<T>(work: impl std::future::Future<Output = T>) -> T {
    RETRY_AFTER.scope(std::cell::Cell::new(None), work).await
}

pub fn take_retry_after() -> Duration {
    RETRY_AFTER
        .try_with(|after| after.take())
        .ok()
        .flatten()
        .map(|at| at.saturating_duration_since(tokio::time::Instant::now()))
        .unwrap_or_default()
}

const API_ORIGIN: &str = "https://api.vpsbg.eu";
/// The pause between two questions to the console (technical section 22). It only spaces the
/// questions; no number of them and no time decides anything.
type Inspections = Duration;
const SECOND: Duration = Duration::from_secs(1);
#[cfg(not(feature = "test-fast-inspection"))]
const INSPECTIONS: Inspections = SECOND;
/// Only the tests of the deployment module enable this feature, through their
/// dev-dependency; a release never does.
#[cfg(feature = "test-fast-inspection")]
const INSPECTIONS: Inspections = Duration::from_millis(1);

/// Why the console is asked again, for the status of the order.
const NO_ANSWER: &str = "the provider does not answer";
const LOCKED: &str = "the provider keeps the machine locked";
const WORKING: &str = "the provider has not finished its last change";

/// What the console did with one change of a server, as far as its answers show.
#[derive(Default)]
struct Seen {
    answered: bool,
    accepted: bool,
    refusal: Option<PluginError>,
    /// The server was locked after the change was sent.
    locked: bool,
}

/// What an unlocked server shows of one change.
enum Effect {
    Shown,
    Working,
    Missing,
    Failed(PluginError),
}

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
        // `Timeout`: the console did not answer, which refuses no machine.
        let server = console.inspect(machine_id).await.map_err(|error| {
            if error.is_unanswered() {
                PluginError::Timeout
            } else {
                error
            }
        })?;
        if !provisioned(&server)? {
            // The order is still in progress. Keep the machine for the next inspection.
            return Err(PluginError::Timeout);
        }
        check_snp(&server)?;
        if lock_state(&server)? {
            return Err(PluginError::locked());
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
        let deletion = console.request(
            Method::DELETE,
            path.as_str()[API_ORIGIN.len()..].to_owned(),
            Vec::new(),
            None,
            &[204],
        );
        let look = || async {
            match console.inspect(machine_id).await {
                Err(PluginError::Provider(404)) => Ok(Some(Value::Null)),
                server => Ok(server_absent(&server?).then_some(Value::Null)),
            }
        };
        console.or_seen(deletion, look).await?;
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
        console.send_image_deletion(image_id).await?;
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
            launch_sha256: match server["startup_script"]["exists"].as_bool() {
                Some(true) => Some(launch_sha256(&server)?),
                _ => None,
            },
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
        self.deploy_on_schedule_for_test(net, session, image, plan, Duration::ZERO)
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
                let server_id = server_id.to_string();
                let read = || console.inspect(&server_id);
                let server = console.unlocked(wait, read).await?;
                check_snp(&server)?;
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
            if let Some((hostname, _)) = &label {
                if console.pinned_server() != Some(server_id)
                    && server["hostname"].as_str() != Some(*hostname)
                {
                    return Err(invalid_response("API server has another order label"));
                }
            }
            let address = select_public_ip(addresses(&server)?)
                .ok_or_else(|| invalid_response("API server has no eligible public IP address"))?
                .to_string();
            console.check_deployment()?;
            console.set_step(DeployStep::Upload);
            console.set_machine(server_id);
            // Inspection and restart keep the disk. Only deployment can reinstall it.
            let launch = label.as_ref().map(|(hostname, label)| {
                // The order label of an ordered server; a pinned one keeps its own name.
                let name = server["hostname"].as_str().unwrap_or(hostname);
                let data = daughter_locator::envelope(&label.locator, server_id, label.port);
                (name, data)
            });
            if existing.is_some() {
                let seed = launch.as_ref().map(|(name, data)| (*name, data.as_str()));
                console
                    .reinstall(server_id, parse_ip(&address)?, seed, wait)
                    .await?;
            }
            let mut repeated = None;
            let receipt = if let Some((_, label)) = &label {
                let name = order_image_name(label.digest);
                let (receipt, twice) = console
                    .upload_order_image(image, &name, &digest, wait)
                    .await?;
                repeated = twice.then_some(name);
                receipt
            } else {
                console.upload_bytes(image, IMAGE_BASENAME, &digest).await?
            };
            let image_id = positive_id(&receipt["id"])
                .ok_or_else(|| invalid_response("API upload response has no positive image ID"))?;
            console.check_deployment()?;
            console.set_step(DeployStep::Start);
            // On a purchased machine the launch data can only be made after allocation:
            // the daughter locator includes the provider-assigned server ID.
            if let (None, Some((name, data))) = (existing, launch) {
                console
                    .reinstall(server_id, parse_ip(&address)?, Some((name, &data)), wait)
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
            if let Some(name) = repeated {
                console.delete_duplicates(&name, image_id).await;
            }
            Ok(Machine {
                machine_id: server_id.to_string(),
                address,
                running: true,
                image_id: Some(image_id.to_string()),
                launch_sha256: None,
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

/// The SHA-256 of the launch data that the console reports of `server`.
fn launch_sha256(server: &Value) -> Result<[u8; 32], PluginError> {
    let mut digest = [0; 32];
    server["startup_script"]["sha256"]
        .as_str()
        .and_then(|text| hex::decode_to_slice(text, &mut digest).ok())
        .ok_or_else(|| invalid_response("API launch data have no SHA-256"))?;
    Ok(digest)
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

#[derive(Default)]
struct Spacing {
    elapsed: Duration,
    retry_after: Duration,
}

struct Console<'a> {
    net: &'a Origins,
    credential: &'a Credential,
    progress: Mutex<Progress>,
    observer: Option<&'a dyn DeployProgress>,
    /// The `Retry-After` of the last refused request.
    spacing: Mutex<Spacing>,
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
            spacing: Mutex::default(),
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

    /// Sends `call` again while its error says `again`, until the deployment ends. A call without
    /// a deployment returns the error to its caller.
    async fn repeated<T, F>(
        &self,
        wait: Inspections,
        again: fn(&PluginError) -> bool,
        call: impl Fn() -> F,
    ) -> Result<T, PluginError>
    where
        F: std::future::Future<Output = Result<T, PluginError>>,
    {
        loop {
            match call().await {
                Err(error) if self.observer.is_some() && again(&error) => {}
                result => return result,
            }
            self.pause(NO_ANSWER, wait).await;
            self.check_deployment()?;
        }
    }

    /// A read of a deployment: no answer tells nothing, so the read goes again.
    async fn answered<T, F>(
        &self,
        wait: Inspections,
        read: impl Fn() -> F,
    ) -> Result<T, PluginError>
    where
        F: std::future::Future<Output = Result<T, PluginError>>,
    {
        self.repeated(wait, PluginError::is_unanswered, read).await
    }

    /// Asks again after a pause, at least the one that the console named.
    async fn pause(&self, reason: &'static str, wait: Inspections) {
        if let Some(observer) = self.observer {
            observer.waiting(Some(reason));
        }
        self.delay(wait).await;
    }

    fn spacing(&self) -> MutexGuard<'_, Spacing> {
        self.spacing
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    async fn delay(&self, step: Duration) {
        let (next, after) = {
            let spacing = self.spacing();
            (spacing.elapsed.saturating_add(step), spacing.retry_after)
        };
        // An answer may cancel this sleep. Only a completed pause advances the series.
        tokio::time::sleep(next.max(after)).await;
        *self.spacing() = Spacing {
            elapsed: next,
            ..Spacing::default()
        };
    }

    fn settled(&self) {
        *self.spacing() = Spacing::default();
        if let Some(observer) = self.observer {
            observer.finished();
            observer.waiting(None);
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

    /// Leaves `request` open for as long as the console takes. Meanwhile `look` reads whether its
    /// effect is there; then nobody needs the answer any more. Until then the answer or a broken
    /// connection decides.
    async fn or_seen<T, L>(
        &self,
        request: impl std::future::Future<Output = Result<T, PluginError>>,
        look: impl Fn() -> L,
    ) -> Result<T, PluginError>
    where
        L: std::future::Future<Output = Result<Option<T>, PluginError>>,
    {
        tokio::pin!(request);
        loop {
            tokio::select! {
                biased;
                answer = &mut request => return answer,
                () = self.delay(SECOND) => {}
            }
            if let Some(observer) = self.observer {
                observer.waiting(Some(NO_ANSWER));
            }
            tokio::select! {
                biased;
                answer = &mut request => return answer,
                seen = look() => match seen {
                    Ok(Some(seen)) => {
                        self.settled();
                        return Ok(seen);
                    }
                    Err(error) if !error.is_unanswered() => return Err(error),
                    _ => {}
                }
            }
        }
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
        let changes = method != Method::GET;
        // A full account refuses an upload as invalid too, and gets a free place later.
        let fixed = method != Method::DELETE && path != "/v1/measured-boot-images";
        if let Some(observer) = self.observer.filter(|_| changes) {
            if observer.finish_requested() {
                return Err(bad_request("deployment ended"));
            }
            observer.changing();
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
            // A 408 says only that the console waited too long.
            if changes
                && matches!(&response, Ok((head, _))
                    if (400..500).contains(&head.status) && head.status != 408)
            {
                observer.refused();
            }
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
        let after = head
            .headers
            .get(http::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.trim().parse().ok())
            .map(|seconds: u64| Duration::from_secs(seconds));
        if let Some(after) = after {
            let _ = RETRY_AFTER.try_with(|deadline| {
                let at = tokio::time::Instant::now().checked_add(after);
                deadline.set(deadline.get().max(at));
            });
            let mut spacing = self.spacing();
            spacing.retry_after = after.max(spacing.retry_after);
        }
        if fixed && head.status == 422 && names_invalid_fields(&body) {
            return Err(PluginError::invalid());
        }
        if !statuses.contains(&head.status) {
            return Err(PluginError::Provider(head.status));
        }
        if head.status == 204 {
            return Ok(Value::Null);
        }
        let mut deserializer = serde_json::Deserializer::from_slice(&body);
        let mut value = StrictValue::deserialize(&mut deserializer)
            .map_err(|_| PluginError::unreadable())?
            .0;
        deserializer.end().map_err(|_| PluginError::unreadable())?;
        let token = std::str::from_utf8(&self.credential.token)
            .map_err(|_| PluginError::BadCredential("API token is invalid".to_owned()))?;
        if let Some(password) = bootstrap {
            redact(&mut value, password);
        }
        redact(&mut value, token);
        Ok(value)
    }

    /// Canon change C5.11, GOSH Sandbox Security Protocol S8.3: the SHA-256 of the decimal
    /// account `id` that the API answers for this token, which must also read the complete server
    /// and image listings of that account, the scope of every daughter order.
    async fn tenant(&self) -> Result<[u8; 32], PluginError> {
        let account = self
            .request(Method::GET, "/v1/user".to_owned(), Vec::new(), None, &[200])
            .await?;
        let id = positive_id(&account["id"])
            .ok_or_else(|| invalid_response("API account response has no positive ID"))?;
        self.servers().await?;
        self.images().await?;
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
        let (mut room, mut length) = (Room::default(), 0);
        loop {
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
            length += data
                .iter()
                .map(|record| record.to_string().len())
                .sum::<usize>();
            if !room.holds(length) {
                return Err(invalid_response("no free memory for the API collection"));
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

    /// One change of a server by the table of console requests (technical section 22.7). Only
    /// what the console shows decides; the pause between two readings decides nothing.
    ///
    /// - Accepted: read on until `effect` shows this change or its failure. A server that is
    ///   unlocked without the change, also at the look after the pause, fails the attempt.
    /// - Refused: on a locked server the change goes again once the server is unlocked; on an
    ///   unlocked one the refusal stands.
    /// - Still open: read on beside it. The effect settles the change, else its answer does.
    /// - No answer: read on. A server that is unlocked without the change did not take it, and
    ///   the change goes again.
    ///
    async fn change<S, R>(
        &self,
        server_id: u64,
        wait: Inspections,
        send: impl Fn() -> S,
        read: impl Fn() -> R,
        effect: impl Fn(&Value, &Seen) -> Result<Effect, PluginError>,
    ) -> Result<(), PluginError>
    where
        S: std::future::Future<Output = Result<Value, PluginError>>,
        R: std::future::Future<Output = Result<Value, PluginError>>,
    {
        loop {
            self.check_deployment()?;
            let mut seen = Seen::default();
            let sending = send();
            tokio::pin!(sending);
            tokio::select! {
                biased;
                answer = &mut sending => self.receipt(server_id, answer, &mut seen)?,
                () = self.delay(SECOND) => {}
            }
            let ended = loop {
                // Nobody uses a pinned server before its change is over, an ended order included.
                // An ordered server is deleted instead.
                if self.pinned_server() != Some(server_id) {
                    self.check_deployment()?;
                }
                let current = read().await;
                let reason = match current {
                    Err(error) if error.is_unanswered() => NO_ANSWER,
                    Err(error) => return Err(error),
                    Ok(current) if current["locked"].as_bool() == Some(true) => {
                        seen.locked = true;
                        LOCKED
                    }
                    Ok(current) => {
                        match effect(&current, &seen)? {
                            Effect::Shown => {
                                self.settled();
                                return Ok(());
                            }
                            Effect::Failed(error) => break Some(error),
                            Effect::Working => WORKING,
                            Effect::Missing if !seen.answered => WORKING,
                            Effect::Missing => {
                                let busy =
                                    matches!(seen.refusal, Some(PluginError::Provider(409 | 423)));
                                if !busy && seen.refusal.is_some() {
                                    break seen.refusal;
                                }
                                // A lost reply can precede a late lock. Check the live
                                // state at the time of the retry before sending anything.
                                self.pause(WORKING, wait).await;
                                let current = self.unlocked(wait, &read).await?;
                                match effect(&current, &seen)? {
                                    Effect::Shown => {
                                        self.settled();
                                        return Ok(());
                                    }
                                    Effect::Failed(error) => break Some(error),
                                    Effect::Working => continue,
                                    Effect::Missing => {}
                                }
                                break seen.accepted.then(|| {
                                    invalid_response(
                                        "API accepted a change of the server without its effect",
                                    )
                                });
                            }
                        }
                    }
                };
                if seen.answered {
                    self.pause(reason, wait).await;
                } else {
                    tokio::select! {
                        biased;
                        answer = &mut sending => self.receipt(server_id, answer, &mut seen)?,
                        () = self.pause(reason, wait) => {}
                    }
                }
            };
            if let Some(error) = ended {
                self.settled();
                return Err(error);
            }
        }
    }

    /// The console's answer to a change of the server.
    fn receipt(
        &self,
        server_id: u64,
        answer: Result<Value, PluginError>,
        seen: &mut Seen,
    ) -> Result<(), PluginError> {
        seen.answered = true;
        match answer {
            Ok(receipt) => {
                exact_server(&receipt, server_id)?;
                seen.accepted = true;
            }
            Err(error) if self.observer.is_none() => return Err(error),
            Err(error) if error.is_unanswered() => {}
            Err(error) => seen.refusal = Some(error),
        }
        Ok(())
    }

    /// The server once it is unlocked. A call without a deployment does not wait.
    async fn unlocked<F>(
        &self,
        wait: Inspections,
        read: impl Fn() -> F,
    ) -> Result<Value, PluginError>
    where
        F: std::future::Future<Output = Result<Value, PluginError>>,
    {
        loop {
            let current = self.answered(wait, &read).await?;
            if !lock_state(&current)? {
                return Ok(current);
            }
            if self.observer.is_none() {
                return Err(PluginError::locked());
            }
            self.pause(LOCKED, wait).await;
            self.check_deployment()?;
        }
    }

    async fn stop(&self, machine_id: &str, wait: Inspections) -> Result<(), PluginError> {
        let machine_id = identifier(machine_id)?;
        let target = machine_id.to_string();
        let read = || self.inspect(&target);
        let current = if self.observer.is_some() && self.pinned_server() == Some(machine_id) {
            self.unlocked(wait, read).await?
        } else {
            self.answered(wait, read).await?
        };
        if running_state(&current)? {
            let send = || {
                self.request(
                    Method::POST,
                    format!("/v1/servers/{machine_id}/stop"),
                    Vec::new(),
                    None,
                    &[200],
                )
            };
            self.change(machine_id, wait, send, read, |server, seen| {
                Ok(match running_state(server)? {
                    false => Effect::Shown,
                    // An accepted stop runs while the guest shuts down.
                    true if seen.accepted && !seen.locked => Effect::Working,
                    true => Effect::Missing,
                })
            })
            .await?;
        }
        self.detach_pinned(machine_id, wait).await
    }

    /// Test builds: detaches the boot image of the pinned server, which no deletion ends. An
    /// ordered server keeps its image until it is deleted.
    async fn detach_pinned(&self, server_id: u64, wait: Inspections) -> Result<(), PluginError> {
        if self.pinned_server() != Some(server_id) {
            return Ok(());
        }
        let target = server_id.to_string();
        let read = || self.inspect(&target);
        let attached = |server: &Value| !server["state"]["measured_boot"]["kernel_image"].is_null();
        if !attached(&self.unlocked(wait, read).await?) {
            return Ok(());
        }
        let send = || {
            self.request(
                Method::POST,
                format!("/v1/servers/{server_id}/measured-boot"),
                br#"{"kernel_image_id":null}"#.to_vec(),
                Some("application/json"),
                &[200],
            )
        };
        self.change(server_id, wait, send, read, |server, seen| {
            Ok(match attached(server) {
                false => Effect::Shown,
                true if seen.accepted && !seen.locked => Effect::Working,
                true => Effect::Missing,
            })
        })
        .await
    }

    /// Uploads the image of an order and says whether it may have arrived twice. An upload
    /// without an answer never holds the server: the image that the listing shows is used, and
    /// one that it does not show is sent again. An account without a free place gets one while
    /// images of ended orders are left; otherwise the refusal stands.
    async fn upload_order_image(
        &self,
        image: &[u8],
        name: &str,
        sha256: &str,
        wait: Inspections,
    ) -> Result<(Value, bool), PluginError> {
        self.delete_ended_images(wait).await?;
        let mut repeated = false;
        loop {
            let upload = self.upload_bytes(image, name, sha256);
            let look = || async {
                self.check_deployment()?;
                self.arrived_image(name, image.len()).await
            };
            let error = match self.or_seen(upload, look).await {
                Ok(receipt) => return Ok((receipt, repeated)),
                Err(error) => error,
            };
            if error.is_unanswered() {
                self.pause(NO_ANSWER, wait).await;
                self.check_deployment()?;
                let read = || self.arrived_image(name, image.len());
                if let Some(arrived) = self.answered(wait, read).await? {
                    return Ok((arrived, repeated));
                }
                repeated = true;
                // A full account can leave an upload without an answer.
                self.delete_ended_images(wait).await?;
            } else if !matches!(error, PluginError::Provider(422))
                || !self.delete_ended_images(wait).await?
            {
                return Err(error);
            }
            self.check_deployment()?;
        }
    }

    /// The unused image with exactly this name and size, the newest one if there are several.
    async fn arrived_image(&self, name: &str, size: usize) -> Result<Option<Value>, PluginError> {
        let images = self.images().await?;
        let arrived = images
            .into_iter()
            .filter(|image| {
                image["name"].as_str() == Some(name)
                    && image["size"].as_u64() == Some(size as u64)
                    && image["in_use"].as_bool() == Some(false)
            })
            .max_by_key(|image| positive_id(&image["id"]));
        if let Some(id) = arrived.as_ref().and_then(|image| positive_id(&image["id"])) {
            self.set_image(id);
            self.settled();
        }
        Ok(arrived)
    }

    /// Deletes the other images of an order whose upload went out more than once. What appears
    /// only later is deleted with the order.
    async fn delete_duplicates(&self, name: &str, image_id: u64) {
        let Ok(images) = self.images().await else {
            return;
        };
        for image in images {
            let id = positive_id(&image["id"]).filter(|id| *id != image_id);
            let unused = image["in_use"].as_bool() == Some(false);
            if let (Some(id), true) = (id, unused && image["name"].as_str() == Some(name)) {
                let _ = self.send_image_deletion(id).await;
            }
        }
        self.settled();
    }

    /// Asks the console to delete an image; done once it says so or the listing lacks the image.
    async fn send_image_deletion(&self, id: u64) -> Result<Value, PluginError> {
        let deletion = self.request(
            Method::DELETE,
            format!("/v1/measured-boot-images/{id}"),
            Vec::new(),
            None,
            &[204],
        );
        let look = || async {
            self.check_deployment()?;
            Ok((!self.image_present(id).await?).then_some(Value::Null))
        };
        self.or_seen(deletion, look).await
    }

    /// Deletes every unused image of an ended order, also one that appeared only after the order
    /// was cleaned or before this process began; whether a place became free.
    async fn delete_ended_images(&self, wait: Inspections) -> Result<bool, PluginError> {
        let ended: BTreeSet<_> = self
            .observer
            .and_then(DeployProgress::reclaimable_order_labels)
            .unwrap_or_default()
            .iter()
            .filter(|label| order_hostname(label).is_ok())
            .map(|label| order_image_name(label))
            .collect();
        if ended.is_empty() {
            return Ok(false);
        }
        let images = self.answered(wait, || self.images()).await?;
        let mut unused = BTreeSet::new();
        for image in &images {
            let id = positive_id(&image["id"])
                .ok_or_else(|| invalid_response("invalid boot image ID"))?;
            let uploading = |name: &str| {
                let names = UPLOADING.lock().unwrap_or_else(|e| e.into_inner());
                names.iter().any(|n| n == name)
            };
            if let (Some(false), Some(name)) = (image["in_use"].as_bool(), image["name"].as_str()) {
                if ended.contains(name) && !uploading(name) {
                    unused.insert(id);
                }
            }
        }
        let mut freed = false;
        for id in unused {
            loop {
                self.check_deployment()?;
                match self.send_image_deletion(id).await {
                    Err(error) if error.is_unanswered() => {
                        self.pause(NO_ANSWER, wait).await;
                        self.check_deployment()?;
                        if self.answered(wait, || self.image_present(id)).await? {
                            continue;
                        }
                        freed = true;
                    }
                    Ok(_) | Err(PluginError::Provider(404)) => freed = true,
                    // The console keeps this one; the next attempt asks again.
                    Err(_) => {}
                }
                break;
            }
        }
        self.settled();
        Ok(freed)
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
            .map_err(|_| bad_request("could not create upload boundary"))?;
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
    /// Labeled orders carry their launch data in the same request.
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
        let read = || self.target(server_id, expected_ip);
        let current = self.unlocked(wait, read).await?;
        if wrong_label(&current) {
            return Err(invalid_response("API server has another order label"));
        }
        let os_image = positive_id(&current["server_image"]["id"])
            .ok_or_else(|| invalid_response("API server has no current bootstrap OS image"))?;
        let digest: [u8; 32] = Sha256::digest(envelope.as_bytes()).into();
        let attached = |server: &Value| -> Result<bool, PluginError> {
            let script = &server["startup_script"];
            Ok(script["exists"].as_bool() == Some(true)
                && script["type"].as_str() == Some("cloud_init")
                && script["bytes"].as_u64() == Some(envelope.len() as u64)
                && launch_sha256(server)? == digest)
        };
        // Then the launch data do not show the reinstall; only its answer or its lock does.
        let before = seed.is_none() || attached(&current)?;
        self.detach_pinned(server_id, wait).await?;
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
        let send = || {
            self.request_with_bootstrap(
                Method::POST,
                format!("/v1/servers/{server_id}/reinstall"),
                body.clone(),
                Some("application/json"),
                &[200, 202],
                Some(&password),
            )
        };
        self.change(server_id, wait, send, read, |server, seen| {
            if wrong_label(server) || positive_id(&server["server_image"]["id"]) != Some(os_image) {
                return Err(invalid_response(
                    "API server changed its order label or bootstrap image",
                ));
            }
            // The guest reads only the launch data: whether the bootstrap system on the disk still
            // installs itself (`state.cloud_init_installing`) does not matter to it. A disk that is
            // clean twice does no harm.
            let shown = seed.is_none() || attached(server)?;
            Ok(if !shown || (before && !seen.accepted && !seen.locked) {
                Effect::Missing
            } else if seed.is_some() && !running_state(server)? {
                Effect::Working
            } else {
                Effect::Shown
            })
        })
        .await
    }

    /// Selects the image. A selection starts no server that is off, so an unlocked server that
    /// shows this image and is off was switched off by its guest.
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
        let read = || self.target(server_id, expected_ip);
        self.unlocked(wait, read).await?;
        let body = serde_json::to_vec(&json!({"kernel_image_id":image_id}))
            .map_err(|_| bad_request("API selection request is invalid"))?;
        let send = || {
            self.request(
                Method::POST,
                format!("/v1/servers/{server_id}/measured-boot"),
                body.clone(),
                Some("application/json"),
                &[200],
            )
        };
        self.change(server_id, wait, send, read, |server, _| {
            let selected = positive_id(&server["state"]["measured_boot"]["kernel_image"]["id"])
                == Some(image_id);
            Ok(match server["state"]["running"].as_bool() {
                Some(true) if selected => Effect::Shown,
                Some(false) if selected => Effect::Failed(PluginError::switched_off()),
                _ if selected => Effect::Working,
                _ => Effect::Missing,
            })
        })
        .await?;
        Ok(json!({"server_id":server_id,"image_id":image_id,
            "status":"api-state-confirmed","attestation_verified":false}))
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

    /// The server that an open or lost order bought: the newest one with the order's name that
    /// is not in `known`, in the form of the console's answer.
    async fn arrived_server(
        &self,
        name: &Value,
        known: &BTreeSet<u64>,
    ) -> Result<Option<Value>, PluginError> {
        let servers = self.servers().await?;
        let new = servers
            .into_iter()
            .filter(|server| server["hostname"] == *name && !server_absent(server))
            .filter(|server| positive_id(&server["id"]).is_some_and(|id| !known.contains(&id)));
        let newest = new.max_by_key(|server| positive_id(&server["id"]));
        Ok(newest.map(|server| json!({"data":[server]})))
    }

    async fn create(&self, plan: &Value, wait: Inspections) -> Result<Value, PluginError> {
        validate_plan(plan)?;
        let plans = self.answered(wait, || self.plans()).await?;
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
        if chosen.is_none() || matches.next().is_some() {
            return Err(bad_request(
                "requested plan is unknown or ambiguous; creation was not sent",
            ));
        }
        // A plan that is sold out now can be available again.
        if chosen
            .and_then(|entry| entry.get("available"))
            .is_some_and(|value| value.as_bool() != Some(true))
        {
            return Err(invalid_response(
                "requested plan is unavailable; creation was not sent",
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
        // The servers that this order did not buy.
        let mut known = BTreeSet::new();
        if self.observer.is_some() {
            let servers = self.answered(wait, || self.servers()).await?;
            known.extend(
                servers
                    .iter()
                    .filter_map(|server| positive_id(&server["id"])),
            );
        }
        self.check_deployment()?;
        self.set_step(DeployStep::Order);
        let order = self.repeated(wait, not_taken, || {
            self.request_with_bootstrap(
                Method::POST,
                "/v1/servers".to_owned(),
                body.clone(),
                Some("application/json"),
                &[201, 202],
                Some(&password),
            )
        });
        let look = || self.arrived_server(&plan["name"], &known);
        let result = self.or_seen(order, look).await?;
        let mut observed_ips = None;
        let mut observed_snp = false;
        let created = result["data"]
            .as_array()
            .filter(|servers| servers.len() == 1)
            .and_then(|servers| servers.first())
            .ok_or_else(|| invalid_response("API create receipt must contain one server"))?;
        let server_id = positive_id(&created["id"])
            .ok_or_else(|| invalid_response("API create receipt has no positive server ID"))?;
        self.set_machine(server_id);
        self.check_deployment()?;
        observe_create(created, &mut observed_ips, &mut observed_snp, false)?;
        self.pause(WORKING, wait).await;
        let target = server_id.to_string();
        // Technical section 22: the order is inspected until the machine is up and
        // never reissued; only a refusal or a failed order ends it, and an
        // inspection that gets no answer is repeated at the next one.
        loop {
            self.check_deployment()?;
            let mut current = match self.answered(wait, || self.inspect(&target)).await {
                Err(error) if error.is_unanswered() => {
                    self.pause(NO_ANSWER, wait).await;
                    continue;
                }
                result => result?,
            };
            redact(&mut current, &password);
            let active = provisioned(&current)?;
            let complete = observe_create(&current, &mut observed_ips, &mut observed_snp, active)?;
            if active && complete && !lock_state(&current)? {
                self.settled();
                return Ok(current);
            }
            self.pause(WORKING, wait).await;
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
                .map_err(|_| bad_request("bootstrap credential randomness is unavailable"))?;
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

fn provisioned(server: &Value) -> Result<bool, PluginError> {
    match server["status"].as_str() {
        Some("active") => Ok(true),
        Some("processing") => Ok(false),
        Some(_) => Err(invalid_response(
            "API server did not enter an active provisioning state",
        )),
        None => Err(invalid_response("API server status is invalid")),
    }
}

fn observe_create(
    server: &Value,
    observed_ips: &mut Option<BTreeSet<IpAddr>>,
    observed_snp: &mut bool,
    active: bool,
) -> Result<bool, PluginError> {
    // Technical section 22: a machine without its address yet is a wait, also when active.
    let ips = match server.get("ip_addresses") {
        Some(Value::Array(values)) if !values.is_empty() => Some(addresses(server)?),
        None | Some(Value::Null | Value::Array(_)) if observed_ips.is_none() => None,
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

/// The API refuses an invalid request with "a message and errors keyed by field".
fn names_invalid_fields(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .is_ok_and(|body| body["errors"].as_object().is_some_and(|e| !e.is_empty()))
}

/// The console took nothing of a request that it limited.
fn not_taken(error: &PluginError) -> bool {
    matches!(error, PluginError::Provider(429))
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

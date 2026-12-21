//! A local machine double for certification tests. It does not implement
//! provider ordering, upload, labels or deletion. Inspection and confirmed
//! shutdown still exercise the production VPSBG plugin over fixture HTTPS.

use async_trait::async_trait;
use serde_json::Value;
use tee_miner_provider_api::{
    ConsolePlugin, ConsoleResources, DeployFailure, DeployProgress, DeployStep, Machine, Origins,
    PluginError, Profile, Session,
};
use zeroize::Zeroizing;

pub(super) struct TestConsole;

#[async_trait]
impl ConsolePlugin for TestConsole {
    fn name(&self) -> &'static str {
        "vpsbg"
    }
    fn adapter(&self) -> &'static [u8] {
        b"console double"
    }
    fn check_profile(&self, p: &Profile) -> Result<(), String> {
        tee_deploy_vpsbg::Vpsbg.check_profile(p)
    }
    async fn activate(
        &self,
        n: &Origins,
        p: &Profile,
        c: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        tee_deploy_vpsbg::Vpsbg.activate(n, p, c).await
    }
    async fn deploy(
        &self,
        n: &Origins,
        s: &Session,
        image: &[u8],
        _: &Value,
        label: tee_miner_provider_api::OrderLabel<'_>,
        progress: &dyn DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        assert_eq!(image, super::support::IMAGE);
        assert_eq!(
            label.digest.len(),
            64,
            "the order processor supplies its order label"
        );
        progress.record(DeployStep::Request, None, None);
        let mut machine = tee_deploy_vpsbg::Vpsbg
            .inspect(n, s, super::support::MACHINE_ID)
            .await
            .map_err(|error| DeployFailure {
                step: DeployStep::Request,
                error,
                machine_id: None,
                image_id: None,
            })?;
        // The fixture, unlike a real provider, starts with an installed image.
        machine.image_id = Some("456".into());
        progress.record(DeployStep::Start, Some(&machine.machine_id), Some("456"));
        Ok(machine)
    }
    async fn inspect(&self, n: &Origins, s: &Session, id: &str) -> Result<Machine, PluginError> {
        tee_deploy_vpsbg::Vpsbg.inspect(n, s, id).await
    }
    async fn check_reuse(&self, n: &Origins, s: &Session, id: &str) -> Result<(), PluginError> {
        tee_deploy_vpsbg::Vpsbg.check_reuse(n, s, id).await
    }
    async fn stop(&self, n: &Origins, s: &Session, id: &str) -> Result<(), PluginError> {
        tee_deploy_vpsbg::Vpsbg.stop(n, s, id).await
    }
    async fn find(
        &self,
        _: &Origins,
        _: &Session,
        _: &str,
    ) -> Result<ConsoleResources, PluginError> {
        Ok(ConsoleResources {
            machine_ids: vec![],
            image_ids: vec![],
        })
    }
    async fn delete_machine(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
    async fn delete_image(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
}

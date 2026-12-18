use sha2::{Digest, Sha256};

use crate::{bounds::at_most, HardwareIdentity, ProviderPolicy, VerifyError, MAX_PROVIDER_IDS};

pub(crate) fn check_provider(
    identity: &HardwareIdentity,
    policy: &ProviderPolicy,
) -> Result<(), VerifyError> {
    match policy {
        ProviderPolicy::A => Ok(()),
        ProviderPolicy::UnsupportedC | ProviderPolicy::UnsupportedDcea => {
            Err(VerifyError::UnsupportedEvidence)
        }
        ProviderPolicy::B {
            tdx_ppid_sha256,
            snp_chip_ids,
        } => {
            at_most(tdx_ppid_sha256.len(), MAX_PROVIDER_IDS)?;
            at_most(snp_chip_ids.len(), MAX_PROVIDER_IDS)?;
            let admitted = match identity {
                HardwareIdentity::Tdx { ppid, .. } => {
                    let digest: [u8; 32] = Sha256::digest(ppid).into();
                    tdx_ppid_sha256.contains(&digest)
                }
                HardwareIdentity::Snp { chip_id, .. } => {
                    *chip_id != [0; 64] && snp_chip_ids.contains(chip_id)
                }
                HardwareIdentity::Nitro => false,
            };
            admitted.then_some(()).ok_or(VerifyError::ProviderRejected)
        }
    }
}

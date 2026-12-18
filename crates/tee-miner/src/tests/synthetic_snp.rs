//! SNP evidence of the verifier stand's synthetic hierarchy, never hardware
//! evidence: the miner's own attestor over reports that the fixture signs.
use crate::runtime::SnpAttestor;
use std::sync::atomic::{AtomicBool, Ordering};
use tee_miner_verifier as verifier;

#[allow(dead_code)]
#[path = "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod snp;
pub(super) use snp::{collateral, policy, NOW};

/// Whether the synthetic chip runs the firmware update that raises its
/// microcode SVN to 2; the market run's critical change sets it.
pub(super) static FIRMWARE_UPDATED: AtomicBool = AtomicBool::new(false);

fn case() -> snp::ReportCase {
    match FIRMWARE_UPDATED.load(Ordering::SeqCst) {
        true => snp::ReportCase::MicrocodeTwo,
        false => snp::ReportCase::Good,
    }
}

pub(super) fn attestor() -> SnpAttestor {
    SnpAttestor::new_for_test(|report_data| Ok(snp::report(&report_data, case())))
}

/// The collateral of the chip's current firmware.
pub(super) fn current_collateral() -> verifier::Collateral {
    match FIRMWARE_UPDATED.load(Ordering::SeqCst) {
        true => snp::collateral_microcode_2(),
        false => collateral(),
    }
}

//! Confidential-inference provider transport components for the measured plugin boundary.
//! Integration must obtain a full X6 appraisal before it can retain a live
//! handle or send any private bytes.

mod binding;
mod capture;
mod chutes;
pub mod chutes_codec;
pub mod ehbp;
mod ppq;
mod tinfoil;

pub use tinfoil::{TinfoilCapturePlugin, TINFOIL_EXPORTER_LABEL};

pub use chutes::{ChutesCapturePlugin, CHUTES_EXPORTER_LABEL};

pub use ppq::{PpqCapturePlugin, PPQ_EXPORTER_LABEL};

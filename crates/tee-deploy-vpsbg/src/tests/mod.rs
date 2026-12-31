//! Frozen console acceptance: local HTTPS only; no cloud or hardware claim.

mod create;
mod deploy_failure;
mod existing_machine;
mod harness;
mod identifiers;
mod lost_upload;
mod order_resources;
mod public_ip;
#[cfg(feature = "test-purchase-guard")]
mod purchase_guard;
mod reference;
mod refusals;
mod stop;

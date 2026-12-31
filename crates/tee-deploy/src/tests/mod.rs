//! Frozen local deployment acceptance; no live provider or hardware claims.

mod answer_vectors;
mod api;
mod chain_fixture;
mod console;
mod daughter_answer;
mod daughter_boot;
mod daughter_chain;
mod operator;
mod orders;
mod registration;
pub(crate) mod support;
mod tls;
mod tls_fixture;
mod vcek_fixture;
mod vcek_peer;

thread_local! {
    /// The seconds that a test let pass on the module's clock after its start.
    static CLOCK_STEP: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn clock_step() -> u64 {
    CLOCK_STEP.get()
}

//! In-memory market seller and its bounded buyer-to-miner transport.
//!
//! The chain adapter supplies the events, standard-wallet signing, fixed
//! contract identities and measured fees; `network` is the adapter of a
//! network. This crate defines no node wire protocol or wallet key encoding:
//! `sdk_key_file` hands a key to the pinned AVM SDK in that SDK's key file
//! format, and the SDK builds and sends each message.

mod calls;
pub mod daughter;
pub mod daughter_chain;
pub mod daughter_tls;
pub mod evidence;
pub mod k1;
pub mod mining;
pub mod module_hosting;
pub mod network;
pub mod policy_opening;
pub mod sandbox;
pub mod sandbox_run;
pub mod sdk_key_file;
mod state;
pub mod stream_opening;
mod transport;

/// The shared test fixtures name this crate as its dependents do.
#[cfg(test)]
extern crate self as tee_seller;

#[cfg(feature = "test-market")]
pub mod test_market;

// Technical section 15, "Local stand wiring (`test-certificates` only)".
#[cfg(feature = "test-certificates")]
#[allow(dead_code, clippy::all)]
#[rustfmt::skip]
#[path = "../../tee-deploy/src/event_log_capnp.rs"]
mod event_log_capnp;
#[cfg(feature = "test-certificates")]
pub mod stand;

/// Technical section 16, item 2: a panic prints only its status, to stdout. The default hook prints
/// the panic payload, which may carry data.
pub fn hide_panic_payloads() {
    std::panic::set_hook(Box::new(|_| println!("tee-seller: status=500")));
}

pub use calls::{method_id, offer_request, send_body, tariff, VERIFIER_CALL_FEE};
pub use state::{
    expire_at, Action, Admission, BookAccount, BookOf, BuyerRequest, Event, Fees, GuestClock,
    Identities, Seller, SellerError, SystemClock, WalletCall,
};
pub use tee_miner_provider_api::StreamFormat;
pub use transport::{
    retry_wallet_refusal, wallet_nonce, Chain, ChainUpdate, NativeAccount, Runtime, SandboxRun,
    SendError, TlsIdentity,
};

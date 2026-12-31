//! The GOSH Sandbox customer client (GOSH Sandbox §§2, 5; Interfaces §§4.3-4.4, 5): it builds,
//! funds and deploys the customer's independent order exactly once, follows the order's proven
//! events to the finalized delivery of the selected seller, verifies the Delivery opening, its original evidence
//! and a fresh live attestation on the actual TLS connection, signs Access for the scoped token
//! and then runs the E2B-compatible base operations over that connection.
#![forbid(unsafe_code)]

pub mod capsule;
pub mod connection;
pub mod envd;
pub mod export;
pub mod lifecycle;
pub mod order;
pub mod sandbox;
pub mod session;
pub mod subscription;

/// Why the client stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A request or value that cannot form a valid order, refused before funding.
    Invalid,
    /// A submission whose outcome is not known; it never authorizes a repetition (§2, EP-02).
    Unresolved,
    /// A submission the network proved refused.
    Refused,
    /// The recipient refused the call with this status, as the customer wallet's proven
    /// `tee.call.failed` shows (M G11).
    Failed(u64),
    /// The order is not created, not delivered or closed for this operation.
    State(&'static str),
    /// A chain fact, opening, evidence or response that does not verify.
    Unverified(&'static str),
    /// The supervisor answered with this HTTP status.
    Status(u16),
    /// The sandbox was not delivered: the reason of the last attempt of the seller's module, or
    /// `order_time_exceeded`. The order is closed and returned `refund` SHELL base units.
    Undelivered { reason: String, refund: u128 },
    /// The connection failed before a response.
    Transport(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid => f.write_str("invalid"),
            Error::Unresolved => f.write_str("unresolved submission"),
            Error::Refused => f.write_str("refused"),
            Error::Failed(s) => write!(f, "refused by the recipient: status {s}"),
            Error::State(s) => write!(f, "state: {s}"),
            Error::Unverified(s) => write!(f, "unverified: {s}"),
            Error::Status(s) => write!(f, "status {s}"),
            Error::Undelivered { reason, refund } => {
                write!(
                    f,
                    "not delivered: {reason}; refund {refund} SHELL base units"
                )
            }
            Error::Transport(s) => write!(f, "transport: {s}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// The tests include `examples/rent_on_network.rs`, which names this crate.
#[cfg(test)]
extern crate self as sandbox_client;
#[cfg(test)]
mod tests;

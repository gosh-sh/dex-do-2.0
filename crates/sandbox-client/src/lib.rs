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

impl Error {
    /// Stable, payload-free category for support reports and metrics.
    ///
    /// The category describes what the client observed. In particular,
    /// `submission_unresolved` means the outcome is unknown, not that it
    /// failed. Never resubmit or fund another order on this signal alone;
    /// reconcile the original submission against authenticated evidence.
    ///
    /// Use this instead of `Display` when the report should not include
    /// underlying transport details, statuses or other error context.
    ///
    /// For example, a public report can show the attempted operation and this
    /// code without printing the underlying error:
    ///
    /// ```
    /// use sandbox_client::Error;
    ///
    /// let error = Error::Unresolved;
    /// let report = format!("operation=deploy_order diagnostic={}", error.diagnostic_code());
    /// assert_eq!(report, "operation=deploy_order diagnostic=submission_unresolved");
    ///
    /// let error = Error::Transport("private transport context".into());
    /// assert_eq!(error.diagnostic_code(), "transport");
    /// ```
    pub const fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unresolved => "submission_unresolved",
            Self::Refused => "submission_refused",
            Self::Failed(_) => "recipient_failed",
            Self::State(_) => "invalid_state",
            Self::Unverified(_) => "unverified",
            Self::Status(_) => "http_status",
            Self::Transport(_) => "transport",
        }
    }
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

#[cfg(test)]
mod diagnostic_tests {
    use super::Error;

    #[test]
    fn diagnostic_codes_distinguish_unknown_submissions_from_refusals() {
        let cases = [
            (Error::Invalid, "invalid"),
            (Error::Unresolved, "submission_unresolved"),
            (Error::Refused, "submission_refused"),
            (Error::Failed(621), "recipient_failed"),
            (Error::State("lease closed"), "invalid_state"),
            (Error::Unverified("order evidence"), "unverified"),
            (Error::Status(503), "http_status"),
            (Error::Transport("fixture".into()), "transport"),
        ];
        for (error, expected) in cases {
            assert_eq!(error.diagnostic_code(), expected);
        }
    }

    #[test]
    fn diagnostic_codes_do_not_include_variable_error_details() {
        assert_eq!(
            Error::Transport("fixture transport detail one".into()).diagnostic_code(),
            Error::Transport("fixture transport detail two".into()).diagnostic_code(),
        );
        assert_eq!(
            Error::Failed(621).diagnostic_code(),
            Error::Failed(622).diagnostic_code(),
        );
        assert_eq!(
            Error::Status(401).diagnostic_code(),
            Error::Status(503).diagnostic_code(),
        );
    }
}

//! Canonical GOSH Sandbox records (GOSH Sandbox §4, GOSH Sandbox Interfaces
//! §§1-2): RFC 8785 canonical UTF-8 JSON with unsigned decimal-string
//! integers and lowercase hex bytes, the typed base records, their hashes and
//! the SBC3 certificate with its W4 carrier.
//!
//! Every decoder accepts exactly the canonical bytes of its record and
//! nothing else: the expected member names are read in sorted order, so an
//! unknown, duplicate, missing or reordered member, whitespace, a
//! noncanonical escape, a JSON number or `null` is refused.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod canon;
pub mod crypto;
pub mod protected;
pub mod records;
pub mod sbc3;

pub use records::*;

/// Why a record or carrier was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not the canonical bytes of the record, or a value outside its type.
    Malformed,
    /// An integer above the width of its type, or a checked sum or product
    /// that does not fit.
    Overflow,
}

pub type Result<T> = core::result::Result<T, Error>;

#[cfg(feature = "std")]
impl std::error::Error for Error {}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed",
            Error::Overflow => "overflow",
        })
    }
}

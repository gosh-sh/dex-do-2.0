//! Versioned module attestation and answer signatures. The stable Wallet
//! identifier is distinct from its current Ed25519 signing key.
use alloc::vec::Vec;

use crate::{k1, Hash, Shared};

pub const REGISTRATION: &[u8] = b"tee.module.registration.v2\0";
pub const ANSWER: &[u8] = b"tee.module.answer.v2\0";

/// Canonical signature preimage. Callers hash with SHA-256, then sign or
/// verify using the actual attested operational key. The 32-byte digest is
/// SHA-256(challenge nonce || owner-binding digest), the original TDA/TDD
/// answer digest, or the separately domain-defined relay context digest.
pub fn preimage(
    domain: &[u8],
    shared: &Shared,
    wallet_id: &Hash,
    generation: u64,
    digest: &Hash,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain.len() + 32 + 64 + 32 + 8 + 32);
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&shared.gosh);
    bytes.extend_from_slice(&k1::wallet(shared, wallet_id).0);
    bytes.extend_from_slice(wallet_id);
    bytes.extend_from_slice(&generation.to_le_bytes());
    bytes.extend_from_slice(digest);
    bytes
}

/// Native terminal acknowledgement for an already pending V2 operation.
/// Measured ordinary terminal receiver: indexed patch <=1 SHELL, near
/// 64 KiB full replacement <=2 SHELL, including memory.
pub const TERMINAL_METHOD: u64 = 0xbd45a19ca6826589;
pub const TERMINAL_FUEL: u128 = 2 * crate::FEE_UNIT;
pub const TERMINAL_ROUTE: u128 = TERMINAL_FUEL + crate::DELIVERY_FEE;
pub const RELAY: &[u8] = b"tee.module.relay.v2\0";
pub const DELIVERY: u8 = 0;
pub const DISPOSAL: u8 = 1;

pub const TERMINAL_BODY_BYTES: usize = 49;
pub fn terminal_body(
    id: &Hash,
    order: u64,
    module_generation: u64,
    kind: u8,
) -> [u8; TERMINAL_BODY_BYTES] {
    let mut body = [0; TERMINAL_BODY_BYTES];
    body[..32].copy_from_slice(id);
    body[32..40].copy_from_slice(&order.to_le_bytes());
    body[40..48].copy_from_slice(&module_generation.to_le_bytes());
    body[48] = kind;
    body
}

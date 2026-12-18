//! The primitives of GOSH Sandbox §4: SHA-256, the K1 BLAKE3 and strict
//! Ed25519. Inside a contract they are the AVM host functions; elsewhere the
//! pinned Rust implementations.

use curve25519_dalek::edwards::CompressedEdwardsY;

#[cfg(target_arch = "wasm32")]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    avm_contract_sdk::crypto::sha256(data)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// K1 BLAKE3, as the AVM computes `init_data_hash`.
pub fn blake3(data: &[u8]) -> [u8; 32] {
    tee_market_api::blake3::hash(data)
}

/// Strict Ed25519 over `message` itself: invalid or small-order keys and R,
/// noncanonical S and invalid signatures fail.
#[cfg(target_arch = "wasm32")]
pub fn verify_strict(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    avm_contract_sdk::crypto::ed25519_verify(key, signature, message)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn verify_strict(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(k) = ed25519_dalek::VerifyingKey::from_bytes(key) else {
        return false;
    };
    k.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .is_ok()
}

/// Interfaces §1 `Ed`: a canonical Ed25519 public key that strict
/// verification can accept: a curve point in its canonical encoding and not
/// of small order.
pub fn ed_key_valid(key: &[u8; 32]) -> bool {
    CompressedEdwardsY(*key)
        .decompress()
        .is_some_and(|p| p.compress().0 == *key && !p.is_small_order())
}

/// Interfaces §1 `Kem`: a canonical X25519 public key, the little-endian
/// u-coordinate below 2^255 - 19 with the top bit clear.
pub fn kem_key_valid(key: &[u8; 32]) -> bool {
    let top = key[31];
    if top & 0x80 != 0 {
        return false;
    }
    // Only values with byte 31 = 0x7f and bytes 1..=30 all 0xff can reach p.
    !(top == 0x7f && key[1..31].iter().all(|b| *b == 0xff) && key[0] >= 0xed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_canonical_bound() {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert!(!kem_key_valid(&p));
        p[0] = 0xec;
        assert!(kem_key_valid(&p));
        assert!(kem_key_valid(&[0; 32]));
        let mut high = [0; 32];
        high[31] = 0x80;
        assert!(!kem_key_valid(&high));
    }

    #[test]
    fn ed_keys_are_points_in_canonical_form() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes();
        assert!(ed_key_valid(&key));
        // The identity point has small order.
        let mut identity = [0; 32];
        identity[0] = 1;
        assert!(!ed_key_valid(&identity));
        // y = p + 1 encodes the identity noncanonically.
        let mut y = [0xff; 32];
        y[0] = 0xee;
        y[31] = 0x7f;
        assert!(!ed_key_valid(&y));
    }
}

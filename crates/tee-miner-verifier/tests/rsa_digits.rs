//! The digits of the big numbers of RSA (`TEE_Miner_Technical_Specification.md` §20.4).
#![cfg(feature = "snp")]

/// Section 20.4: RSA has 32-bit digits, whose products fit into 64 bits; 64-bit ones, whose products need
/// `i64.mul_wide_u` or the software `__multi3`, only with wide arithmetic.
#[test]
fn rsa_has_64_bit_digits_only_with_wide_arithmetic() {
    let digit = rsa::BigUint::from(1u8).get_limb(0);
    let bits = if cfg!(feature = "wide-arithmetic") {
        64
    } else {
        32
    };
    assert_eq!(8 * std::mem::size_of_val(&digit), bits);
}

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

#[cfg(target_arch = "wasm32")]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    avm_contract_sdk::crypto::sha256(data)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

pub fn blake3(data: &[u8]) -> [u8; 32] {
    tee_market_api::blake3::hash(data)
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::verify_strict;
    use alloc::vec::Vec;
    use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

    fn reference(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(k) = VerifyingKey::from_bytes(key) else {
            return false;
        };
        k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
            .is_ok()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const SMALL_ORDER: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ];

    #[test]
    fn rfc8032_vectors() {
        let cases = [
            ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
            ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
             "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
        ];
        for (k, m, s) in cases {
            let key: [u8; 32] = hex(k).try_into().unwrap();
            let sig: [u8; 64] = hex(s).try_into().unwrap();
            assert!(verify_strict(&key, &hex(m), &sig));
            assert!(reference(&key, &hex(m), &sig));
            let mut bad = sig;
            bad[63] ^= 0x10;
            assert!(!verify_strict(&key, &hex(m), &bad));
        }
    }

    #[test]
    fn small_order_keys_and_r_are_refused() {
        let good = SigningKey::from_bytes(&[3; 32]);
        let sig = good.sign(b"m").to_bytes();
        for p in SMALL_ORDER {
            let p: [u8; 32] = hex(p).try_into().unwrap();
            let mut s = sig;
            s[32..].fill(0);
            assert!(!verify_strict(&p, b"m", &s));
            assert_eq!(verify_strict(&p, b"m", &s), reference(&p, b"m", &s));
            let mut r = sig;
            r[..32].copy_from_slice(&p);
            let key = good.verifying_key().to_bytes();
            assert!(!verify_strict(&key, b"m", &r));
            assert_eq!(verify_strict(&key, b"m", &r), reference(&key, b"m", &r));
        }
    }

    #[test]
    fn non_canonical_s_is_refused() {
        let k = SigningKey::from_bytes(&[4; 32]);
        let sig = k.sign(b"msg").to_bytes();
        let key = k.verifying_key().to_bytes();
        let mut s = [0u16; 33];
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            s[i] = v & 0xff;
            carry = v >> 8;
        }
        if carry == 0 {
            let mut bad = sig;
            for i in 0..32 {
                bad[32 + i] = s[i] as u8;
            }
            assert!(!verify_strict(&key, b"msg", &bad));
            assert!(!reference(&key, b"msg", &bad));
        }
        let mut max = sig;
        max[32..].fill(0xff);
        assert!(!verify_strict(&key, b"msg", &max));
    }
}

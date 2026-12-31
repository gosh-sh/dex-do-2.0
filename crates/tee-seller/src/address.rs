//! T §22.6: the address box. The IP and port of a server, encrypted to the Ed25519 key of the one
//! party that must connect, so that no message, event or record shows them.

use ed25519_dalek::{SigningKey, VerifyingKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    OpModeS, Serializable,
};
use rand_core::OsRng;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

/// `enc[32] ‖ ciphertext[34]`.
pub const LEN: usize = 66;
/// The box of a module answer, for the wallet that placed the order.
pub const ANSWER: &str = "tee-market/v1/address";
/// The box of a Sandbox Session, for the access key of the order (Sandbox Interfaces §2).
pub const SESSION: &str = "gosh-sandbox/address";

fn info(purpose: &str, contract: &[u8; 64]) -> Vec<u8> {
    [purpose.as_bytes(), &[0], contract].concat()
}

/// `address` for the holder of the Ed25519 key `reader`; `contract` is the ordering wallet of an
/// answer or the order of a Session. `None` when `reader` is no usable key.
pub fn seal(
    reader: &[u8; 32],
    purpose: &str,
    contract: &[u8; 64],
    address: SocketAddr,
) -> Option<[u8; LEN]> {
    let reader = VerifyingKey::from_bytes(reader).ok()?.to_montgomery();
    let reader = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(reader.as_bytes()).ok()?;
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &reader,
            &info(purpose, contract),
            &mut OsRng,
        )
        .ok()?;
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let plain = [&ip.octets()[..], &address.port().to_be_bytes()].concat();
    let ciphertext = sender.seal(&plain, &[]).ok()?;
    [&enc.to_bytes()[..], &ciphertext].concat().try_into().ok()
}

/// The address in `sealed`; `None` if it does not open with `key` for exactly this purpose and
/// contract.
pub fn open(
    key: &SigningKey,
    purpose: &str,
    contract: &[u8; 64],
    sealed: &[u8],
) -> Option<SocketAddr> {
    let (enc, ciphertext) = sealed.split_at_checked(32)?;
    let secret = Zeroizing::new(key.to_scalar_bytes());
    let secret = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&secret[..]).ok()?;
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).ok()?;
    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &secret,
        &enc,
        &info(purpose, contract),
    )
    .ok()?;
    let plain = receiver.open(ciphertext, &[]).ok()?;
    let (ip, port) = plain.split_first_chunk::<16>()?;
    let port = u16::from_be_bytes(port.try_into().ok()?);
    Some(SocketAddr::new(IpAddr::from(*ip).to_canonical(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 section 7.1, TEST 1.
    fn key() -> SigningKey {
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        SigningKey::from_bytes(&hex::decode(seed).unwrap().try_into().unwrap())
    }

    /// RFC 7748 section 4.1 and RFC 8032 section 5.1.5: the X25519 key pair of an Ed25519 key. The
    /// public value was computed from the map u = (1 + y) / (1 - y) outside the product.
    #[test]
    fn the_x25519_key_is_the_mapped_ed25519_key() {
        let public = key().verifying_key();
        assert_eq!(
            hex::encode(public.as_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let mapped = "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e";
        assert_eq!(hex::encode(public.to_montgomery().as_bytes()), mapped);
        let secret =
            <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&key().to_scalar_bytes()).unwrap();
        let of_secret = X25519HkdfSha256::sk_to_pk(&secret).to_bytes();
        assert_eq!(hex::encode(of_secret), mapped);
    }

    /// Boxes that the HPKE suite of the Python package `cryptography` 50.0.2 sealed to that key.
    #[test]
    fn boxes_of_another_hpke_implementation_open() {
        let answer = hex::decode(concat!(
            "0f610df439a18a9d53cfb463d2570b743bef3a9e98b94cc748cf1061e4ddef76",
            "80d6901fef8de1f3797d57d5068f061bde1eff2f43cf4cfa3aba3e250fb6df6baf84"
        ));
        let session = hex::decode(concat!(
            "58a7783e4726ac1cd58a1e4de79a4edbae898da16c55fa90e7a360a9be407853",
            "47c521ed1d5658f3dfff94c4199a77236b8eac3f4ebcd6f4365f87268ffd282453a2"
        ));
        assert_eq!(
            open(&key(), ANSWER, &[0x43; 64], &answer.unwrap()),
            Some("203.0.113.7:40123".parse().unwrap())
        );
        assert_eq!(
            open(&key(), SESSION, &[0x44; 64], &session.unwrap()),
            Some("[2001:db8::7]:1024".parse().unwrap())
        );
        // The same address and key with AES-256-GCM.
        let other = hex::decode(concat!(
            "f1ab41b1456d77fef77d3e264602626225900051511b773b795f01589579a477",
            "6dd9acde6b3d6d541eefa1de802d4fb0609f26e22f7e72f572479ee96ade1888cc44"
        ));
        assert_eq!(open(&key(), ANSWER, &[0x43; 64], &other.unwrap()), None);
    }

    #[test]
    fn a_box_opens_only_with_its_key_purpose_and_contract() {
        let reader = key().verifying_key().to_bytes();
        for address in ["203.0.113.7:65535", "[2001:db8::7]:1024"] {
            let address: SocketAddr = address.parse().unwrap();
            let sealed = seal(&reader, ANSWER, &[0x43; 64], address).unwrap();
            assert_eq!(open(&key(), ANSWER, &[0x43; 64], &sealed), Some(address));
            // Two boxes of one address have nothing in common.
            assert_ne!(seal(&reader, ANSWER, &[0x43; 64], address), Some(sealed));
            let stranger = SigningKey::from_bytes(&[1; 32]);
            assert_eq!(open(&stranger, ANSWER, &[0x43; 64], &sealed), None);
            assert_eq!(open(&key(), SESSION, &[0x43; 64], &sealed), None);
            assert_eq!(open(&key(), ANSWER, &[0x42; 64], &sealed), None);
            for at in 0..LEN {
                let mut changed = sealed;
                changed[at] ^= 1;
                assert_eq!(open(&key(), ANSWER, &[0x43; 64], &changed), None, "{at}");
            }
            for sealed in [&sealed[..0], &sealed[..32], &sealed[..LEN - 1]] {
                assert_eq!(open(&key(), ANSWER, &[0x43; 64], sealed), None);
            }
        }
    }

    /// Bytes that are no point, and points whose shared secret everybody knows.
    #[test]
    fn nothing_is_sealed_to_an_unusable_key() {
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut no_point = [0; 32];
        no_point[0] = 2;
        for reader in [identity, [0; 32], no_point] {
            let address = "203.0.113.7:8700".parse().unwrap();
            assert_eq!(seal(&reader, ANSWER, &[0x43; 64], address), None);
        }
    }
}

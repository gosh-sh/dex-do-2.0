//! GOSH Sandbox §5 "Optional native inference policy and wallet" and Interfaces §4.3: the recovery
//! capsule of the dedicated inference-wallet seed. HPKE base mode with the T §10.11 suite
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, fresh encapsulation, empty info and
//! AAD = ASCII gosh-sandbox/recovery || 00 || network || full order address; the plaintext is the
//! 32-byte seed and the capsule is enc[32] || ciphertext[48].

use crate::{Error, Result};
use ed25519_dalek::SigningKey;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    OpModeS, Serializable,
};
use rand_core::OsRng;
use sandbox_records::crypto::sha256;
use sandbox_records::sbc3::{self, CAPSULE_LEN};
use sandbox_records::{NetworkRelease, Session, A64};
use zeroize::Zeroizing;

/// Seals `seed` to the customer's `recovery_key` for the order `order` of `network`; `None` when
/// RFC 9180 refuses the key.
pub fn seal(
    recovery_key: &[u8; 32],
    network: &[u8; 32],
    order: &A64,
    seed: &[u8; 32],
) -> Option<[u8; CAPSULE_LEN]> {
    let public = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(recovery_key).ok()?;
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &public,
            &[],
            &mut OsRng,
        )
        .ok()?;
    let ciphertext = sender
        .seal(seed, &sbc3::recovery_aad(network, order))
        .ok()?;
    let mut capsule = [0u8; CAPSULE_LEN];
    let enc = enc.to_bytes();
    if enc.len() != 32 || ciphertext.len() != CAPSULE_LEN - 32 {
        return None;
    }
    capsule[..32].copy_from_slice(&enc);
    capsule[32..].copy_from_slice(&ciphertext);
    Some(capsule)
}

/// Opens `capsule` with the customer's X25519 recovery secret; `None` if it does not open under
/// exactly this network and order.
pub fn open(
    recovery_secret: &[u8; 32],
    network: &[u8; 32],
    order: &A64,
    capsule: &[u8; CAPSULE_LEN],
) -> Option<Zeroizing<[u8; 32]>> {
    let private = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(recovery_secret).ok()?;
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&capsule[..32]).ok()?;
    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &private,
        &enc,
        &[],
    )
    .ok()?;
    let plain = Zeroizing::new(
        receiver
            .open(&capsule[32..], &sbc3::recovery_aad(network, order))
            .ok()?,
    );
    Some(Zeroizing::new(plain.as_slice().try_into().ok()?))
}

/// The customer's recovered inference wallet.
pub struct Recovered {
    pub seed: Zeroizing<[u8; 32]>,
    pub buyer_wallet_pubkey: [u8; 32],
    /// The committed stable ID remains independent of the recovered key.
    pub buyer_wallet_id: [u8; 32],
    /// The canonical K1 inference address of that ID.
    pub wallet: A64,
}

/// GOSH Sandbox §5: verifies the committed capsule against the delivered Session, opens the seed and
/// derives the public key matching the Session and its canonical K1 wallet, before any funding.
pub fn recover(
    release: &NetworkRelease,
    session: &Session,
    recovery_secret: &[u8; 32],
    capsule: &[u8; CAPSULE_LEN],
) -> Result<Recovered> {
    let bad = || Error::Unverified("recovery capsule");
    let inference = session.inference.as_ref().ok_or_else(bad)?;
    if sha256(capsule) != inference.recovery_capsule_sha256 {
        return Err(bad());
    }
    let seed = open(recovery_secret, &session.network, &session.lease, capsule).ok_or_else(bad)?;
    let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let sandbox_records::BuyerWalletIdentity::Stable {
        wallet_id,
        operational_key,
        generation,
    } = inference.buyer_wallet
    else {
        return Err(bad());
    };
    if generation != 1 || key != operational_key {
        return Err(bad());
    }
    let wallet = sbc3::wallet(&release.network, &release.market_package_vector, &wallet_id)
        .map_err(|_| bad())?;
    Ok(Recovered {
        seed,
        buyer_wallet_pubkey: key,
        buyer_wallet_id: wallet_id,
        wallet,
    })
}

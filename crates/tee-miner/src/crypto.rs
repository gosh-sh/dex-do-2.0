use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    OpModeS, Serializable,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub(crate) const MAX_INTEGER: u64 = (1u64 << 53) - 1;

pub(crate) struct Keys {
    sign: Zeroizing<[u8; 32]>,
    kem_secret: Zeroizing<Vec<u8>>,
    pub sign_public: [u8; 32],
    pub kem_public: [u8; 32],
}

impl Keys {
    #[cfg(test)]
    pub fn from_test_bytes(sign_seed: [u8; 32], kem_secret: [u8; 32]) -> Self {
        Self::from_bytes(&sign_seed, &kem_secret).expect("test KEM key")
    }

    /// The keys of their sealed secrets (technical section 6.1).
    pub fn from_bytes(sign_seed: &[u8; 32], kem_secret: &[u8; 32]) -> Option<Self> {
        let sign = SigningKey::from_bytes(sign_seed);
        let private = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(kem_secret).ok()?;
        Some(Self {
            sign_public: sign.verifying_key().to_bytes(),
            kem_public: X25519HkdfSha256::sk_to_pk(&private).to_bytes().into(),
            sign: Zeroizing::new(sign.to_bytes()),
            kem_secret: Zeroizing::new(kem_secret.to_vec()),
        })
    }

    /// The secrets of `sign` and `kem`, for the sealed state (section 6.1).
    pub fn secrets(&self) -> (&[u8], &[u8]) {
        (&self.sign[..], &self.kem_secret)
    }

    /// The `sign` seed and the `kem` secret, for the tests that search responses for them.
    #[cfg(test)]
    pub fn private_bytes_for_test(&self) -> [Vec<u8>; 2] {
        [self.sign.to_vec(), self.kem_secret.to_vec()]
    }

    pub fn new() -> Self {
        let sign = SigningKey::generate(&mut OsRng);
        let (kem_secret, kem_public) = X25519HkdfSha256::gen_keypair(&mut OsRng);
        Self {
            sign_public: sign.verifying_key().to_bytes(),
            kem_public: kem_public.to_bytes().into(),
            sign: Zeroizing::new(sign.to_bytes()),
            kem_secret: Zeroizing::new(kem_secret.to_bytes().to_vec()),
        }
    }

    pub fn sign_digest(&self, digest: &[u8]) -> String {
        hex::encode(SigningKey::from_bytes(&self.sign).sign(digest).to_bytes())
    }

    pub fn open_secret(&self, enc: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
        self.open(b"tee-miner/v1/secret", &[], enc, ciphertext)
    }

    /// Opens an HPKE base-mode message to `kem` with `info` and `aad`.
    pub fn open(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ()> {
        let private =
            <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&self.kem_secret).map_err(|_| ())?;
        let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).map_err(|_| ())?;
        let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &private,
            &enc,
            info,
        )
        .map_err(|_| ())?;
        receiver
            .open(ciphertext, aad)
            .map(Zeroizing::new)
            .map_err(|_| ())
    }
}

/// HPKE base mode to an outside X25519 key with fresh encapsulation; `Err` when
/// RFC 9180 refuses the key (technical sections 6.2 and 10.11).
pub(crate) fn seal_to(
    public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ()> {
    let public = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(public).map_err(|_| ())?;
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &public,
            info,
            &mut OsRng,
        )
        .map_err(|_| ())?;
    let ciphertext = sender.seal(plaintext, aad).map_err(|_| ())?;
    Ok((enc.to_bytes().to_vec(), ciphertext))
}

impl Keys {
    pub fn envelope<T: Serialize>(&self, prefix: &[u8], payload: &T) -> Result<Envelope, ()> {
        let bytes = serde_json::to_vec(payload).map_err(|_| ())?;
        Ok(Envelope {
            sig: self.sign_digest(&tagged_digest(prefix, &bytes)),
            payload: STANDARD.encode(bytes),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Envelope {
    pub payload: String,
    pub sig: String,
}

pub(crate) fn tagged_digest(prefix: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update([0]);
    hash.update(bytes);
    hash.finalize().into()
}

pub(crate) fn report_data(nonce: &[u8; 32], manifest_hash: &[u8; 32]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(b"tee-miner/v1/attest\0");
    hash.update(nonce);
    hash.update(manifest_hash);
    hash.finalize().into()
}

pub(crate) fn owner_binding_digest(
    network: &[u8; 32],
    dapp_id: &[u8; 32],
    account_id: &[u8; 32],
    owner_pubkey: &[u8; 32],
    miner_pubkey: &[u8; 32],
    nonce: &[u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"tee-miner/v1/owner-binding\0");
    hash.update([1]);
    for field in [
        network,
        dapp_id,
        account_id,
        owner_pubkey,
        miner_pubkey,
        nonce,
    ] {
        hash.update(field);
    }
    hash.finalize().into()
}

pub(crate) fn secret_digest(
    sign: &[u8; 32],
    kind: &str,
    target: &str,
    seq: u64,
    enc: &[u8],
    ct: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"tee-miner/v1/secret\0");
    hash.update(sign);
    hash.update([kind.len() as u8]);
    hash.update(kind.as_bytes());
    hash.update([target.len() as u8]);
    hash.update(target.as_bytes());
    hash.update(seq.to_be_bytes());
    hash.update(enc);
    hash.update(ct);
    hash.finalize().into()
}

/// Fields of the 123-byte `TMU3` request certificate preimage (technical section 12.3).
#[derive(Clone, Copy)]
pub(crate) struct RequestCertificate {
    pub miner_pubkey: [u8; 32],
    pub context: [u8; 32],
    pub model_hash: [u8; 32],
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cached_tokens: u32,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub status: u8,
    /// The HTTP status of the outcome.
    pub code: u16,
}

impl RequestCertificate {
    pub fn preimage(&self) -> [u8; 123] {
        let mut bytes = [0u8; 123];
        bytes[..4].copy_from_slice(b"TMU3");
        bytes[4..36].copy_from_slice(&self.miner_pubkey);
        bytes[36..68].copy_from_slice(&self.context);
        bytes[68..100].copy_from_slice(&self.model_hash);
        for (offset, value) in [
            (100, self.input_tokens),
            (104, self.output_tokens),
            (108, self.cached_tokens),
            (112, self.first_token_ms),
            (116, self.generation_ms),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        }
        bytes[120] = self.status;
        bytes[121..].copy_from_slice(&self.code.to_be_bytes());
        bytes
    }
}

/// A request certificate as the receipt and the error bodies carry it
/// (technical sections 10.6 and 12.2): `sig = Ed25519(sign, SHA-256(preimage))`.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct SignedCertificate {
    pub preimage: String,
    pub sig: String,
}

impl Keys {
    pub fn certify(&self, certificate: &RequestCertificate) -> SignedCertificate {
        let preimage = certificate.preimage();
        SignedCertificate {
            preimage: hex::encode(preimage),
            sig: self.sign_digest(&Sha256::digest(preimage)),
        }
    }
}

pub(crate) fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N], ()> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let mut bytes = [0u8; N];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| ())?;
    Ok(bytes)
}

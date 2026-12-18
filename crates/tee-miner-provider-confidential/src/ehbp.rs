// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use ring::{aead, hmac};
use tee_miner_provider_api::PluginError;
use zeroize::Zeroizing;

const RESPONSE_NONCE_LEN: usize = 32;
const CHUNK_LEN_BYTES: usize = 4;
const TAG_BYTES: usize = 16;

type ResponseSecret = Zeroizing<[u8; 32]>;
type Result<T> = std::result::Result<T, PluginError>;

/// EHBP request framing and the secret for its one response.
pub struct EncryptedRequest {
    pub encapsulated_key: [u8; 32],
    pub body: Vec<u8>,
    response_secret: ResponseSecret,
}

fn error(message: &str) -> PluginError {
    PluginError::BadRequest(format!("EHBP {message}"))
}

/// Encrypt to the authenticated enclave X25519 key. The caller must send this
/// wire body only through its qualified connection and session.
pub fn encrypt(public_key: &[u8; 32], plaintext: &[u8]) -> Result<EncryptedRequest> {
    encrypt_with_rng(public_key, plaintext, &mut OsRng)
}

fn encrypt_with_rng(
    public_key: &[u8; 32],
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<EncryptedRequest> {
    if plaintext.is_empty() {
        return Err(error("requires nonempty body"));
    }
    let body_len = plaintext
        .len()
        .checked_add(TAG_BYTES)
        .and_then(|len| u32::try_from(len).ok())
        .ok_or_else(|| error("request body is too large"))?;
    let key = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(public_key)
        .map_err(|_| error("invalid recipient public key"))?;
    let (enc, mut context) = hpke::setup_sender::<AesGcm256, HkdfSha256, X25519HkdfSha256, _>(
        &OpModeS::Base,
        &key,
        b"ehbp request",
        rng,
    )
    .map_err(|_| error("key encapsulation failed"))?;
    let mut body = Zeroizing::new(Vec::with_capacity(CHUNK_LEN_BYTES + body_len as usize));
    body.extend_from_slice(&body_len.to_be_bytes());
    body.extend_from_slice(plaintext);
    let tag = context
        .seal_in_place_detached(&mut body[CHUNK_LEN_BYTES..], &[])
        .map_err(|_| error("request encryption failed"))?;
    body.extend_from_slice(&tag.to_bytes());
    let mut response_secret = Zeroizing::new([0; 32]);
    context
        .export(b"ehbp response", response_secret.as_mut())
        .map_err(|_| error("response key export failed"))?;
    Ok(EncryptedRequest {
        encapsulated_key: enc.to_bytes().into(),
        body: std::mem::take(&mut *body),
        response_secret,
    })
}

impl EncryptedRequest {
    /// Authenticate and decode the exact ordered chunks of this one response.
    /// EHBP wire frames have no final marker. A streaming caller still requires
    /// the provider's final in-band terminal event in the decrypted body.
    pub fn open_response(
        self,
        response_nonce: &[u8; RESPONSE_NONCE_LEN],
        wire: &[u8],
        max_plaintext_bytes: usize,
    ) -> Result<Vec<u8>> {
        open_response(
            &self.response_secret,
            &self.encapsulated_key,
            response_nonce,
            wire,
            max_plaintext_bytes,
        )
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut context = hmac::Context::with_key(&key);
    for part in parts {
        context.update(part);
    }
    let mut result = [0; 32];
    result.copy_from_slice(context.sign().as_ref());
    result
}

fn open_response(
    exported: &[u8; 32],
    enc: &[u8; 32],
    response_nonce: &[u8; RESPONSE_NONCE_LEN],
    mut wire: &[u8],
    max_plaintext_bytes: usize,
) -> Result<Vec<u8>> {
    let mut salt = [0; 64];
    salt[..32].copy_from_slice(enc);
    salt[32..].copy_from_slice(response_nonce);
    let prk = Zeroizing::new(mac(&salt, &[exported]));
    let key = Zeroizing::new(mac(prk.as_ref(), &[b"key", &[1]]));
    let nonce_base = Zeroizing::new(mac(prk.as_ref(), &[b"nonce", &[1]]));
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref())
            .map_err(|_| error("invalid response key"))?,
    );
    let mut plaintext = Zeroizing::new(Vec::new());
    let mut seq = 0u64;
    while !wire.is_empty() {
        let (prefix, rest) = wire
            .split_first_chunk::<CHUNK_LEN_BYTES>()
            .ok_or_else(|| error("truncated response length"))?;
        let length = u32::from_be_bytes(*prefix) as usize;
        let (chunk, remaining) = rest
            .split_at_checked(length)
            .ok_or_else(|| error("truncated response chunk"))?;
        wire = remaining;
        if chunk.is_empty() {
            continue;
        }
        let clear_len = length
            .checked_sub(TAG_BYTES)
            .ok_or_else(|| error("truncated response tag"))?;
        if clear_len > max_plaintext_bytes.saturating_sub(plaintext.len()) {
            return Err(error("response exceeds its plaintext bound"));
        }
        let mut nonce: [u8; 12] = nonce_base[..12].try_into().expect("fixed nonce size");
        for (byte, offset) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
            *byte ^= offset;
        }
        let mut chunk = Zeroizing::new(chunk.to_vec());
        let opened = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut chunk,
            )
            .map_err(|_| error("response authentication failed"))?;
        plaintext.extend_from_slice(opened);
        seq = seq
            .checked_add(1)
            .ok_or_else(|| error("response sequence exhausted"))?;
    }
    if seq == 0 {
        return Err(error("response is missing authenticated chunks"));
    }
    Ok(std::mem::take(&mut *plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECIPIENT: &str = "1a239249ea74403babc01f32df9931a16f71ac8972c461d69fed15640e310639";
    const FIRST: &str =
        "00000022bc7f262bb9cc9116a91e91190ea7bafe0a2fcf81253daf345b068d0cfdf12f8c4eb3";
    const SECOND: &str = "000000176853762c8b1942bc41b1d4117d6118af63c1dd3a966658";

    struct VectorEntropy;

    impl RngCore for VectorEntropy {
        fn next_u32(&mut self) -> u32 {
            0x2222_2222
        }

        fn next_u64(&mut self) -> u64 {
            0x2222_2222_2222_2222
        }

        fn fill_bytes(&mut self, destination: &mut [u8]) {
            assert_eq!(destination.len(), 32);
            destination.fill(0x22);
        }

        fn try_fill_bytes(
            &mut self,
            destination: &mut [u8],
        ) -> std::result::Result<(), rand_core::Error> {
            self.fill_bytes(destination);
            Ok(())
        }
    }

    impl CryptoRng for VectorEntropy {}

    fn vector_request() -> EncryptedRequest {
        let recipient: [u8; 32] = hex::decode(RECIPIENT).unwrap().try_into().unwrap();
        encrypt_with_rng(&recipient, b"request plaintext", &mut VectorEntropy).unwrap()
    }

    #[test]
    fn circl_go_ehbp_differential() {
        let request = vector_request();
        assert_eq!(
            hex::encode(request.encapsulated_key),
            "e3b9708aaa21a7f1e62a95ee28d1e5d60b0fceed6c68599013a54b318e9e0b15"
        );
        assert_eq!(
            hex::encode(&request.body),
            "0000002118aa8fb94a3575e4e9110c9126a32eb39bbc5e734ed3b9447f630a38de76a71747"
        );
        assert_eq!(
            hex::encode(request.response_secret.as_ref()),
            "88c260f0e6f62ce2e4002214e8043b6d5a456756e832cb0bf0d2573a62248d5d"
        );
        let body = hex::decode(format!("{FIRST}00000000{SECOND}")).unwrap();
        assert_eq!(
            request.open_response(&[0x33; 32], &body, 25).unwrap(),
            b"response plaintext second"
        );
    }

    #[test]
    fn ehbp_rejects_reordering_wrong_nonce_and_truncated_frames() {
        let first = hex::decode(FIRST).unwrap();
        let both = hex::decode(format!("{FIRST}{SECOND}")).unwrap();
        let reordered = hex::decode(format!("{SECOND}{FIRST}")).unwrap();
        assert!(vector_request()
            .open_response(&[0x33; 32], &reordered, 25)
            .is_err());
        assert!(vector_request()
            .open_response(&[0x32; 32], &both, 25)
            .is_err());
        assert!(vector_request()
            .open_response(&[0x33; 32], &both[..both.len() - 1], 25)
            .is_err());
        assert!(vector_request()
            .open_response(&[0x33; 32], &both, 24)
            .is_err());
        let mut changed = both;
        changed[4] ^= 1;
        assert!(vector_request()
            .open_response(&[0x33; 32], &changed, 25)
            .is_err());

        // The wire authenticates a complete chunk even at a truncation
        // boundary. A protected stream still needs the in-band terminator.
        assert_eq!(
            vector_request()
                .open_response(&[0x33; 32], &first, 25)
                .unwrap(),
            b"response plaintext"
        );
    }

    #[test]
    fn ehbp_opens_ordered_sse_payload_and_sealed_terminator_for_one_invocation() {
        let request = vector_request();
        let response_nonce = [0x33; 32];
        let mut salt = [0; 64];
        salt[..32].copy_from_slice(&request.encapsulated_key);
        salt[32..].copy_from_slice(&response_nonce);
        let prk = mac(&salt, &[request.response_secret.as_ref()]);
        let open_key = mac(&prk, &[b"key\x01"]);
        let nonce_base = mac(&prk, &[b"nonce\x01"]);
        let sealer =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &open_key).unwrap());
        let event = b"data: {\"id\":\"completion\"}\n\n";
        let end = b"data: [DONE]\n\n";
        let mut response = Vec::new();
        for (seq, event) in [event.as_slice(), end.as_slice()].into_iter().enumerate() {
            let mut nonce: [u8; 12] = nonce_base[..12].try_into().unwrap();
            nonce[11] ^= seq as u8;
            let mut frame = event.to_vec();
            sealer
                .seal_in_place_append_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::empty(),
                    &mut frame,
                )
                .unwrap();
            response.extend_from_slice(&(frame.len() as u32).to_be_bytes());
            response.extend_from_slice(&frame);
        }
        let decoded = request
            .open_response(&response_nonce, &response, 4096)
            .unwrap();
        assert_eq!(decoded, [event.as_slice(), end.as_slice()].concat());
        assert!(vector_request()
            .open_response(&response_nonce, &response[..response.len() - 1], 4096)
            .is_err());
        let mut changed_request = vector_request();
        changed_request.encapsulated_key[0] ^= 1;
        assert!(changed_request
            .open_response(&response_nonce, &response, 4096)
            .is_err());
    }
}

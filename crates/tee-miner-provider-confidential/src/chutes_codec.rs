// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305,
};
use flate2::{bufread::GzDecoder, write::GzEncoder, Compression};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
    MlKem768,
};
use serde_json::Value;
use sha2::Sha256;
use std::io::{Read, Write};
use tee_miner_provider_api::{Decoder, PluginError};
use zeroize::Zeroizing;

const KEM_CIPHERTEXT_BYTES: usize = 1088;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
pub(crate) const REQUEST_INFO: &[u8] = b"e2e-req-v1";
pub(crate) const RESPONSE_INFO: &[u8] = b"e2e-resp-v1";
pub(crate) type DecapsulationKey = <MlKem768 as Kem>::DecapsulationKey;
type Result<T> = std::result::Result<T, PluginError>;

/// One encrypted request body and the private decoder tied to its response.
pub struct EncryptedRequest {
    pub body: Vec<u8>,
    pub decoder: ResponseDecoder,
}

fn error(reason: &str) -> PluginError {
    PluginError::BadRequest(format!("Chutes E2EE {reason}"))
}

/// The pinned protocol's nonstreaming request format. Streaming is withheld
/// because the provider frames do not commit their order or completeness.
pub fn encrypt_nonstream(
    public_key: &[u8],
    body: &Value,
    max_ciphertext_bytes: usize,
    max_plaintext_bytes: usize,
) -> Result<EncryptedRequest> {
    let public_key = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(public_key)
        .map_err(|_| error("invalid ML-KEM public key"))?;
    let (request_ciphertext, shared) = public_key.encapsulate();
    let shared = Zeroizing::new(shared);
    let (response_key, response_public) = MlKem768::generate_keypair();
    let mut nonce = [0; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| error("randomness unavailable"))?;
    let mut body = body.clone();
    let fields = body
        .as_object_mut()
        .ok_or_else(|| error("requires a JSON object"))?;
    if fields
        .get("stream")
        .is_some_and(|stream| stream.as_bool() != Some(false))
    {
        return Err(error("streaming is unsupported"));
    }
    fields.insert("stream".to_owned(), Value::Bool(false));
    fields.insert(
        "e2e_response_pk".to_owned(),
        Value::String(STANDARD.encode(response_public.to_bytes())),
    );
    let plaintext =
        Zeroizing::new(serde_json::to_vec(&body).map_err(|_| error("invalid request body"))?);
    let ciphertext = seal(
        &plaintext,
        request_ciphertext.as_ref(),
        shared.as_ref(),
        nonce,
        REQUEST_INFO,
    )?;
    Ok(EncryptedRequest {
        body: ciphertext,
        decoder: ResponseDecoder {
            response_key: Some(response_key),
            buffered: Vec::new(),
            max_ciphertext_bytes,
            max_plaintext_bytes,
        },
    })
}

fn derive_key(shared: &[u8], ciphertext: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let salt = ciphertext
        .get(..16)
        .ok_or_else(|| error("missing KEM salt"))?;
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), shared)
        .expand(info, key.as_mut())
        .map_err(|_| error("key derivation failed"))?;
    Ok(key)
}

pub(crate) fn seal(
    plaintext: &[u8],
    encapsulated: &[u8],
    shared: &[u8],
    nonce: [u8; NONCE_BYTES],
    info: &[u8],
) -> Result<Vec<u8>> {
    let key = derive_key(shared, encapsulated, info)?;
    let mut compressor = GzEncoder::new(Vec::new(), Compression::default());
    compressor
        .write_all(plaintext)
        .map_err(|_| error("compression failed"))?;
    let compressed = Zeroizing::new(
        compressor
            .finish()
            .map_err(|_| error("compression failed"))?,
    );
    let sealed = ChaCha20Poly1305::new(key.as_ref().into())
        .encrypt((&nonce).into(), compressed.as_slice())
        .map_err(|_| error("encryption failed"))?;
    let mut wire = Vec::with_capacity(encapsulated.len() + nonce.len() + sealed.len());
    wire.extend_from_slice(encapsulated);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&sealed);
    Ok(wire)
}

pub(crate) fn open(
    wire: &[u8],
    key: &DecapsulationKey,
    info: &[u8],
    plaintext_bound: usize,
) -> Result<Vec<u8>> {
    let (encapsulated, tail) = wire
        .split_first_chunk::<KEM_CIPHERTEXT_BYTES>()
        .ok_or_else(|| error("truncated ciphertext"))?;
    let (nonce, encrypted) = tail
        .split_first_chunk::<NONCE_BYTES>()
        .filter(|(_, ciphertext)| ciphertext.len() >= TAG_BYTES)
        .ok_or_else(|| error("truncated response"))?;
    let shared = Zeroizing::new(key.decapsulate(&(*encapsulated).into()));
    let key = derive_key(shared.as_ref(), encapsulated, info)?;
    let compressed = Zeroizing::new(
        ChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(nonce.into(), encrypted)
            .map_err(|_| error("response authentication failed"))?,
    );
    let mut reader = GzDecoder::new(compressed.as_slice());
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take((plaintext_bound as u64).saturating_add(1))
        .read_to_end(&mut plaintext)
        .map_err(|_| error("invalid response compression"))?;
    if plaintext.len() > plaintext_bound || !reader.get_ref().is_empty() {
        return Err(error("invalid response compression or plaintext bound"));
    }
    Ok(std::mem::take(&mut *plaintext))
}

/// Nonstreaming decoder for the core parser. It emits plaintext only once the
/// complete frame has passed AEAD and bounded gzip decoding.
pub struct ResponseDecoder {
    response_key: Option<DecapsulationKey>,
    buffered: Vec<u8>,
    max_ciphertext_bytes: usize,
    max_plaintext_bytes: usize,
}

impl Decoder for ResponseDecoder {
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes> {
        if self.response_key.is_none()
            || chunk.len()
                > self
                    .max_ciphertext_bytes
                    .saturating_sub(self.buffered.len())
        {
            self.response_key = None;
            self.buffered.clear();
            return Err(error("response is closed or exceeds its ciphertext bound"));
        }
        self.buffered.extend_from_slice(&chunk);
        Ok(Bytes::new())
    }

    fn finish(&mut self) -> Result<Bytes> {
        let key = self
            .response_key
            .take()
            .ok_or_else(|| error("response is closed"))?;
        let wire = std::mem::take(&mut self.buffered);
        open(&wire, &key, RESPONSE_INFO, self.max_plaintext_bytes)
            .map(|clear| Bytes::from_owner(Zeroizing::new(clear)))
    }

    fn content_type(&self, _: http::HeaderValue) -> Option<http::HeaderValue> {
        Some(http::HeaderValue::from_static("application/json"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RESPONSE: &[u8] =
        br#"{"id":"completion","model":"m","usage":{"prompt_tokens":8,"completion_tokens":2}}"#;

    fn encrypted_pair(
        ciphertext_bound: usize,
        plaintext_bound: usize,
    ) -> (EncryptedRequest, Vec<u8>) {
        let server_key = DecapsulationKey::from_seed([0x33; 64].into());
        let provider_key = server_key.encapsulation_key().to_bytes();
        let body = json!({"model":"m","messages":[{"role":"user","content":"hello"}]});
        let request = encrypt_nonstream(
            provider_key.as_ref(),
            &body,
            ciphertext_bound,
            plaintext_bound,
        )
        .unwrap();
        let upstream = open(&request.body, &server_key, REQUEST_INFO, 4096).unwrap();
        let upstream: Value = serde_json::from_slice(&upstream).unwrap();
        assert_eq!(upstream["model"], body["model"]);
        assert_eq!(upstream["messages"], body["messages"]);
        assert_eq!(upstream["stream"], json!(false));

        let public = STANDARD
            .decode(upstream["e2e_response_pk"].as_str().unwrap())
            .unwrap();
        let public = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&public).unwrap();
        let (ciphertext, shared) = public.encapsulate_deterministic(&[0x11; 32].into());
        let response = seal(
            RESPONSE,
            ciphertext.as_ref(),
            shared.as_ref(),
            [0x22; 12],
            RESPONSE_INFO,
        )
        .unwrap();
        (request, response)
    }

    #[test]
    fn chutes_independent_hkdf_wire_vector_and_full_nonstream_decoder() {
        let shared = [0x42; 32];
        let ciphertext = [0x21; KEM_CIPHERTEXT_BYTES];
        assert_eq!(
            hex::encode(
                derive_key(&shared, &ciphertext, REQUEST_INFO)
                    .unwrap()
                    .as_ref()
            ),
            "7e06b03c8a39d150260e03f1596ddd3f502084c0b9a95d57758a21afb7369334"
        );
        let (mut request, response) = encrypted_pair(4096, RESPONSE.len());
        for fragment in response.chunks(13) {
            assert!(request
                .decoder
                .decode(Bytes::copy_from_slice(fragment))
                .unwrap()
                .is_empty());
        }
        let clear = request.decoder.finish().unwrap();
        assert_eq!(clear.as_ref(), RESPONSE);
        let document: Value = serde_json::from_slice(&clear).unwrap();
        assert_eq!(document["usage"]["prompt_tokens"], 8);
        assert!(request.decoder.finish().is_err());
    }

    #[test]
    fn response_key_cannot_open_another_invocations_frame() {
        let (mut first, first_wire) = encrypted_pair(4096, RESPONSE.len());
        let (mut second, _) = encrypted_pair(4096, RESPONSE.len());
        second
            .decoder
            .decode(Bytes::copy_from_slice(&first_wire))
            .unwrap();
        assert!(second.decoder.finish().is_err());
        assert!(second.decoder.finish().is_err());
        first.decoder.decode(Bytes::from(first_wire)).unwrap();
        assert_eq!(first.decoder.finish().unwrap().as_ref(), RESPONSE);
    }

    #[test]
    fn chutes_refuses_authentication_failure_bounds_and_streaming() {
        let (mut request, mut wire) = encrypted_pair(4096, RESPONSE.len());
        *wire.last_mut().unwrap() ^= 1;
        assert!(request
            .decoder
            .decode(Bytes::from(wire))
            .unwrap()
            .is_empty());
        assert!(request.decoder.finish().is_err());

        let (mut request, wire) = encrypted_pair(4096, RESPONSE.len() - 1);
        assert!(request
            .decoder
            .decode(Bytes::from(wire))
            .unwrap()
            .is_empty());
        assert!(request.decoder.finish().is_err());

        let (mut request, wire) = encrypted_pair(1024, RESPONSE.len());
        assert!(request.decoder.decode(Bytes::from(wire)).is_err());

        let (mut request, mut wire) = encrypted_pair(4096, RESPONSE.len());
        wire.truncate(500);
        assert!(request
            .decoder
            .decode(Bytes::from(wire))
            .unwrap()
            .is_empty());
        assert!(request.decoder.finish().is_err());

        let key = DecapsulationKey::from_seed([0x33; 64].into());
        let public = key.encapsulation_key().to_bytes();
        assert!(encrypt_nonstream(public.as_ref(), &json!({"stream":true}), 4096, 4096).is_err());
    }
}

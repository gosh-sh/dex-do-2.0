//! Test-only observation of actual DCAP signature calls. Every operation
//! delegates to the unchanged prescribed RustCrypto algorithm/configuration.
use dcap_qvl::{
    config::{Config, CryptoProvider},
    configs::RustCryptoConfig,
    crypto::RustCryptoCrypto,
};
use rustls_pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use std::cell::RefCell;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCall {
    pub public_key: Vec<u8>,
    pub message: Vec<u8>,
}

thread_local! {
    static CALLS: RefCell<Vec<SignatureCall>> = const { RefCell::new(Vec::new()) };
}

pub fn take_calls() -> Vec<SignatureCall> {
    CALLS.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
}

#[derive(Debug)]
struct CountingAlgorithm;
static ALGORITHM: CountingAlgorithm = CountingAlgorithm;

impl SignatureVerificationAlgorithm for CountingAlgorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        CALLS.with(|calls| {
            calls.borrow_mut().push(SignatureCall {
                public_key: public_key.to_vec(),
                message: message.to_vec(),
            });
        });
        RustCryptoCrypto::sig_algo().verify_signature(public_key, message, signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        RustCryptoCrypto::sig_algo().public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        RustCryptoCrypto::sig_algo().signature_alg_id()
    }

    fn fips(&self) -> bool {
        RustCryptoCrypto::sig_algo().fips()
    }

    fn fips_status(&self) -> rustls_pki_types::FipsStatus {
        RustCryptoCrypto::sig_algo().fips_status()
    }
}

pub struct CountingCrypto;
impl CryptoProvider for CountingCrypto {
    fn sig_algo() -> &'static dyn SignatureVerificationAlgorithm {
        &ALGORITHM
    }
    fn sha256(data: &[u8]) -> [u8; 32] {
        RustCryptoCrypto::sha256(data)
    }
    fn sha384(data: &[u8]) -> [u8; 48] {
        RustCryptoCrypto::sha384(data)
    }
}

pub struct CountingConfig;
impl Config for CountingConfig {
    type X509 = <RustCryptoConfig as Config>::X509;
    type SigEncoder = <RustCryptoConfig as Config>::SigEncoder;
    type Crypto = CountingCrypto;
}

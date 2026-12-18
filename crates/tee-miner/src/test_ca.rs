//! Test builds only (technical section 8.1, "Test builds"): the miner's IP
//! certificate, signed at startup with the committed test CA (`test-ca/`),
//! which nothing but test builds trusts.

use crate::tls::TlsIdentity;
use std::{
    net::IpAddr,
    time::{Duration, SystemTime},
};

pub(crate) const CERTIFICATE: &[u8] = include_bytes!("../test-ca/test-ca.der");
const KEY: &[u8] = include_bytes!("../test-ca/test-ca-key.der");
const NAME: &str = "TEE Miner LOCAL TEST CA - NOT TRUSTED";
// The validity of a Let's Encrypt `shortlived` certificate: from an hour before
// issuance, 160 hours.
const BACKDATE: Duration = Duration::from_secs(60 * 60);
const VALIDITY: Duration = Duration::from_secs(160 * 60 * 60);

/// The chain of `identity`'s certificate for `ip`, issued at `now`.
pub fn issue(identity: &TlsIdentity, ip: IpAddr, now: SystemTime) -> Result<Vec<Vec<u8>>, String> {
    let key = rcgen::KeyPair::try_from(KEY).map_err(|_| "invalid test CA key")?;
    let mut issuer = rcgen::CertificateParams::default();
    issuer.distinguished_name = rcgen::DistinguishedName::new();
    issuer
        .distinguished_name
        .push(rcgen::DnType::CommonName, NAME);
    let issuer = issuer
        .self_signed(&key)
        .map_err(|_| "invalid test CA key")?;
    let mut params = rcgen::CertificateParams::new(vec![ip.to_string()])
        .map_err(|_| "invalid certificate IP")?;
    // A subject and the authority key identifier, which strict X.509 clients,
    // such as OpenSSL under Python 3.13, require of a CA-issued leaf.
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, ip.to_string());
    let not_before = now - BACKDATE;
    params.not_before = not_before.into();
    params.not_after = (not_before + VALIDITY).into();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let certificate = params
        .signed_by(&identity.key_pair()?, &issuer, &key)
        .map_err(|_| "cannot sign test certificate")?;
    Ok(vec![certificate.der().to_vec()])
}

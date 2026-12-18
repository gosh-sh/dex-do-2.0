// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{tinfoil_config, Reject, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1};
use serde_json::Value;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{
    name::GeneralName, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName,
};
use x509_cert::Certificate;

fn invalid(message: impl Into<String>) -> Reject {
    Reject::Release(message.into())
}

fn bytes(value: &Value) -> Result<Vec<u8>> {
    STANDARD
        .decode(
            value
                .as_str()
                .ok_or_else(|| invalid("missing base64 field"))?,
        )
        .map_err(|_| invalid("invalid base64 field"))
}

fn certificate(der: &[u8]) -> Result<Certificate> {
    Certificate::from_der(der).map_err(|e| invalid(format!("invalid certificate: {e}")))
}

fn check_time(cert: &Certificate, time: i64) -> Result<()> {
    let validity = cert.tbs_certificate().validity();
    if time < 0
        || (time as u64) < validity.not_before.to_unix_duration().as_secs()
        || (time as u64) > validity.not_after.to_unix_duration().as_secs()
    {
        return Err(invalid("certificate is not valid at integrated time"));
    }
    Ok(())
}

fn check_issued(cert: &Certificate, issuer: &Certificate) -> Result<()> {
    if cert.tbs_certificate().issuer() != issuer.tbs_certificate().subject()
        || cert.signature_algorithm() != cert.tbs_certificate().signature()
        || cert.signature_algorithm().oid.to_string() != "1.2.840.10045.4.3.3"
    {
        return Err(invalid(
            "certificate issuer or signature algorithm mismatch",
        ));
    }
    let key = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| invalid("invalid issuer public key"))?;
    let signature = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| invalid("invalid certificate signature"))?;
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|_| invalid("invalid certificate encoding"))?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key)
        .verify(&tbs, signature)
        .map_err(|_| invalid("certificate signature mismatch"))
}

fn extension<'a>(cert: &'a Certificate, oid: &str) -> Result<Option<&'a [u8]>> {
    let mut found = None;
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id.to_string() == oid {
            if found.is_some() {
                return Err(invalid("duplicate certificate extension"));
            }
            found = Some(ext.extn_value.as_bytes());
        }
    }
    Ok(found)
}

fn required_extension<'a>(cert: &'a Certificate, oid: &str) -> Result<&'a [u8]> {
    extension(cert, oid)?.ok_or_else(|| invalid(format!("missing certificate extension {oid}")))
}

fn utf8_extension(value: &[u8]) -> Result<&str> {
    let s = x509_cert::der::asn1::Utf8StringRef::from_der(value)
        .map_err(|_| invalid("invalid Fulcio UTF8 extension"))?;
    Ok(s.as_str())
}

fn check_identity(cert: &Certificate, repo: &str) -> Result<()> {
    let (owner, name) = repo
        .split_once('/')
        .ok_or_else(|| invalid("invalid repository"))?;
    if owner.is_empty()
        || name.is_empty()
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
        || name.contains('/')
    {
        return Err(invalid("invalid repository"));
    }
    let extensions = cert
        .tbs_certificate()
        .extensions()
        .ok_or_else(|| invalid("missing certificate extensions"))?;
    let mut seen = std::collections::HashSet::new();
    for ext in extensions {
        let oid = ext.extn_id.to_string();
        if !seen.insert(oid.clone()) {
            return Err(invalid("duplicate certificate extension"));
        }
        if ext.critical
            && !matches!(
                oid.as_str(),
                "2.5.29.15" | "2.5.29.17" | "2.5.29.19" | "2.5.29.37"
            )
        {
            return Err(invalid("unrecognized critical certificate extension"));
        }
    }
    let eku = ExtendedKeyUsage::from_der(required_extension(cert, "2.5.29.37")?)
        .map_err(|_| invalid("invalid extended key usage"))?;
    if !eku
        .0
        .iter()
        .any(|oid| oid.to_string() == "1.3.6.1.5.5.7.3.3")
    {
        return Err(invalid("certificate is not valid for code signing"));
    }
    let usage = KeyUsage::from_der(required_extension(cert, "2.5.29.15")?)
        .map_err(|_| invalid("invalid key usage"))?;
    if !usage.digital_signature() {
        return Err(invalid("certificate cannot sign"));
    }
    if let Some(value) = extension(cert, "2.5.29.19")? {
        if BasicConstraints::from_der(value)
            .map_err(|_| invalid("invalid basic constraints"))?
            .ca
        {
            return Err(invalid("signer is a CA"));
        }
    }
    let san = SubjectAltName::from_der(required_extension(cert, "2.5.29.17")?)
        .map_err(|_| invalid("invalid SAN"))?;
    let prefix = format!("https://github.com/{repo}/.github/workflows/");
    let matches = san.0.iter().any(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => uri
            .as_str()
            .strip_prefix(prefix.as_str())
            .and_then(|s| s.split_once('@'))
            .is_some_and(|(workflow, reference)| {
                !workflow.is_empty()
                    && reference
                        .strip_prefix("refs/tags/")
                        .is_some_and(|tag| !tag.is_empty())
            }),
        _ => false,
    });
    if !matches {
        return Err(invalid("certificate workflow identity mismatch"));
    }
    let issuer = "https://token.actions.githubusercontent.com";
    let mut found_issuer = false;
    if let Some(value) = extension(cert, "1.3.6.1.4.1.57264.1.1")? {
        if value != issuer.as_bytes() {
            return Err(invalid("OIDC issuer mismatch"));
        }
        found_issuer = true;
    }
    if let Some(value) = extension(cert, "1.3.6.1.4.1.57264.1.8")? {
        if utf8_extension(value)? != issuer {
            return Err(invalid("OIDC issuer mismatch"));
        }
        found_issuer = true;
    }
    if !found_issuer {
        return Err(invalid("missing OIDC issuer"));
    }
    let mut found_repo = false;
    if let Some(value) = extension(cert, "1.3.6.1.4.1.57264.1.5")? {
        if value != repo.as_bytes() {
            return Err(invalid("source repository mismatch"));
        }
        found_repo = true;
    }
    if let Some(value) = extension(cert, "1.3.6.1.4.1.57264.1.12")? {
        if utf8_extension(value)? != format!("https://github.com/{repo}") {
            return Err(invalid("source repository mismatch"));
        }
        found_repo = true;
    }
    if !found_repo {
        return Err(invalid("missing source repository"));
    }
    if !utf8_extension(required_extension(cert, "1.3.6.1.4.1.57264.1.14")?)?
        .strip_prefix("refs/tags/")
        .is_some_and(|tag| !tag.is_empty())
    {
        return Err(invalid("source repository ref is not a tag"));
    }
    Ok(())
}

fn verify_chain(leaf: &Certificate, time: i64, root: &Value) -> Result<Vec<u8>> {
    let authorities = root["certificateAuthorities"]
        .as_array()
        .ok_or_else(|| invalid("invalid trusted root"))?;
    let time_ns =
        u128::try_from(time).map_err(|_| invalid("invalid integrated time"))? * 1_000_000_000;
    for authority in authorities {
        let start = authority
            .pointer("/validFor/start")
            .and_then(Value::as_str)
            .and_then(crate::sigstore_sct::timestamp_ns)
            .ok_or_else(|| invalid("invalid trusted CA validity start"))?;
        let end = authority
            .pointer("/validFor/end")
            .map(|value| {
                value
                    .as_str()
                    .and_then(crate::sigstore_sct::timestamp_ns)
                    .ok_or_else(|| invalid("invalid trusted CA validity end"))
            })
            .transpose()?;
        if end.is_some_and(|end| end < start) {
            return Err(invalid("invalid trusted CA validity range"));
        }
        if time_ns < start || end.is_some_and(|end| time_ns > end) {
            continue;
        }
        let chain = authority["certChain"]["certificates"]
            .as_array()
            .ok_or_else(|| invalid("invalid trusted CA chain"))?;
        if chain.is_empty() {
            continue;
        }
        let ders: Vec<Vec<u8>> = chain
            .iter()
            .map(|c| bytes(&c["rawBytes"]))
            .collect::<Result<_>>()?;
        let certs: Vec<Certificate> = ders.iter().map(|d| certificate(d)).collect::<Result<_>>()?;
        if check_time(leaf, time).is_err() || check_issued(leaf, &certs[0]).is_err() {
            continue;
        }
        if certs.iter().any(|cert| check_time(cert, time).is_err()) {
            continue;
        }
        if certs
            .windows(2)
            .any(|pair| check_issued(&pair[0], &pair[1]).is_err())
        {
            continue;
        }
        return Ok(ders[0].clone());
    }
    Err(invalid("no trusted Fulcio certificate chain"))
}

/// What a verified Tinfoil release signs that the SDK pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TinfoilSignedRelease {
    /// The SNP launch measurement, lowercase hex.
    pub snp_measurement: String,
    /// SHA-256 of the release's deployment config, lowercase hex: the value
    /// a newer CVM image expects in HOST_DATA or MRCONFIGID.
    pub config_sha256: String,
    pub rtmr1: String,
    pub rtmr2: String,
}

/// Verify a Sigstore bundle offline and return the release it signs.
pub(crate) fn verify_tinfoil_sigstore_release(
    bundle: &Value,
    repo: &str,
    digest: &str,
    root: &Value,
    now_seconds: u64,
) -> Result<TinfoilSignedRelease> {
    if bundle["mediaType"].as_str() != Some("application/vnd.dev.sigstore.bundle.v0.3+json") {
        return Err(invalid("unsupported bundle media type"));
    }
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid artifact SHA-256"));
    }
    let envelope = &bundle["dsseEnvelope"];
    let leaf_der = bytes(&bundle["verificationMaterial"]["certificate"]["rawBytes"])?;
    let leaf = certificate(&leaf_der)?;
    let entries = bundle["verificationMaterial"]["tlogEntries"]
        .as_array()
        .ok_or_else(|| invalid("missing transparency log"))?;
    if entries.len() != 1 {
        return Err(invalid("expected exactly one transparency entry"));
    }
    let time = crate::sigstore_rekor::verify_rekor(&entries[0], envelope, &leaf_der, root)
        .map_err(invalid)?;
    if u64::try_from(time).map_err(|_| invalid("invalid integration time"))? > now_seconds {
        return Err(invalid("integrated time is after P13 time"));
    }
    let issuer_der = verify_chain(&leaf, time, root)?;
    check_identity(&leaf, repo)?;
    crate::sigstore_sct::verify_sct(&leaf_der, &issuer_der, root).map_err(invalid)?;
    let payload_type = envelope["payloadType"]
        .as_str()
        .ok_or_else(|| invalid("missing DSSE payload type"))?;
    if payload_type != "application/vnd.in-toto+json" {
        return Err(invalid("unexpected DSSE payload type"));
    }
    let payload = bytes(&envelope["payload"])?;
    let signatures = envelope["signatures"]
        .as_array()
        .ok_or_else(|| invalid("missing DSSE signature"))?;
    if signatures.len() != 1 {
        return Err(invalid("expected exactly one DSSE signature"));
    }
    let signature = bytes(&signatures[0]["sig"])?;
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(&payload);
    let spki = leaf.tbs_certificate().subject_public_key_info();
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| invalid("invalid signer public key"))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
        .verify(&pae, &signature)
        .map_err(|_| invalid("invalid DSSE signature"))?;
    let statement: Value =
        serde_json::from_slice(&payload).map_err(|_| invalid("invalid signed predicate JSON"))?;
    if statement["_type"] != "https://in-toto.io/Statement/v1"
        || statement["predicateType"] != "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1"
    {
        return Err(invalid("unsupported attestation statement"));
    }
    let subjects = statement["subject"]
        .as_array()
        .ok_or_else(|| invalid("missing subjects"))?;
    if !subjects.iter().any(|subject| {
        subject["digest"]["sha256"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case(digest))
    }) {
        return Err(invalid("artifact digest mismatch"));
    }
    signed_release(&statement["predicate"], repo)
}

/// Read the SNP measurement and config hash from a signed release predicate,
/// refusing a release whose deployment configuration enables a router
/// override.
fn signed_release(predicate: &Value, repo: &str) -> Result<TinfoilSignedRelease> {
    let rtmr = |name| {
        predicate["tdx_measurement"][name]
            .as_str()
            .filter(|value| value.len() == 96 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| invalid("invalid TDX measurement"))
    };
    let measurement = predicate["snp_measurement"]
        .as_str()
        .ok_or_else(|| invalid("missing SNP measurement"))?;
    if measurement.len() != 96 || !measurement.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid SNP measurement"));
    }
    let config = bytes(&predicate["config"])
        .map_err(|_| invalid("signed release carries no deployment config"))?;
    let cmdline = predicate["cmdline"]
        .as_str()
        .ok_or_else(|| invalid("signed release carries no kernel command line"))?;
    tinfoil_config::verify_tinfoil_deployment_config(&config, cmdline)?;
    tinfoil_config::verify_tinfoil_upstream_image(&config, repo)?;
    Ok(TinfoilSignedRelease {
        snp_measurement: measurement.to_ascii_lowercase(),
        config_sha256: tinfoil_config::config_digest(&config),
        rtmr1: rtmr("rtmr1")?,
        rtmr2: rtmr("rtmr2")?,
    })
}

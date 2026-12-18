// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{sha256, Reject, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const NVIDIA_NRAS_ISSUER: &str = "https://nras.attestation.nvidia.com";
const NVIDIA_NRAS_CLAIMS_VERSION: &str = "3.0";

const GPU_SCHEMA: &str = "confidential-inference.nvidia-gpu-attestation.v1";
const GPU_ATTESTATION_FORMAT: &str = "nvidia.nras.gpu-evidence.v3";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capture {
    schema: String,
    attestation_format: String,
    nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) payload_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) raw_payload_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nras_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nras_gpu_tokens: Option<BTreeMap<String, String>>,
}

impl Capture {
    pub(crate) fn new(
        nonce: String,
        arch: String,
        payload_sha256: String,
        raw_payload_base64: String,
        token: String,
        gpu_tokens: BTreeMap<String, String>,
    ) -> Self {
        Self {
            schema: GPU_SCHEMA.to_owned(),
            attestation_format: GPU_ATTESTATION_FORMAT.to_owned(),
            nonce,
            arch: Some(arch),
            payload_sha256: Some(payload_sha256),
            raw_payload_base64: Some(raw_payload_base64),
            nras_token: Some(token),
            nras_gpu_tokens: Some(gpu_tokens),
        }
    }

    pub(crate) fn appraise(
        &self,
        proof_nonce: &[u8; 32],
        jwks: &Value,
        gpu_count: usize,
        gpu_model: &str,
        now_seconds: u64,
    ) -> Result<()> {
        if self.schema != GPU_SCHEMA || self.attestation_format != GPU_ATTESTATION_FORMAT {
            return Err(Reject::Schema);
        }
        let nonce = hex::encode(proof_nonce);
        if self.nonce != nonce {
            return Err(Reject::Challenge);
        }
        match (&self.raw_payload_base64, &self.payload_sha256) {
            (Some(raw), Some(digest))
                if *digest == format!("sha256:{}", hex::encode(sha256(&crate::base64(raw)?))) => {}
            (None, None) => {}
            _ => return Err(Reject::Malformed),
        }
        let gpus = appraise(
            self.nras_token.as_deref().ok_or(Reject::MissingGpu)?,
            self.nras_gpu_tokens.as_ref().ok_or(Reject::MissingGpu)?,
            jwks,
            &nonce,
            now_seconds,
        )?;
        if gpus.len() != gpu_count
            || gpus
                .iter()
                .any(|gpu| gpu.hardware_model.as_deref() != Some(gpu_model))
        {
            return Err(Reject::Policy);
        }
        Ok(())
    }
}

fn gpu_error(reason: &str) -> Reject {
    Reject::Gpu(reason.to_owned())
}

pub(crate) fn appraise(
    token: &str,
    gpu_tokens: &BTreeMap<String, String>,
    jwks: &Value,
    nonce: &str,
    now_seconds: u64,
) -> Result<Vec<VerifiedNvidiaGpu>> {
    let claims = verify_nvidia_nras_jwt_with_jwks(
        token,
        jwks,
        nonce,
        NVIDIA_NRAS_ISSUER,
        NVIDIA_NRAS_CLAIMS_VERSION,
        now_seconds,
    )?;
    verify_gpu_tokens(
        &claims,
        gpu_tokens,
        jwks,
        nonce,
        NVIDIA_NRAS_ISSUER,
        now_seconds,
    )
}

/// One GPU whose detached NRAS token passed every appraisal check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedNvidiaGpu {
    /// Submodule name NRAS assigned, e.g. `GPU-0`.
    pub(crate) module: String,
    /// Device identity; unique within one attestation.
    pub(crate) ueid: String,
    pub(crate) hardware_model: Option<String>,
    pub(crate) driver_version: Option<String>,
    pub(crate) vbios_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Boolean per-GPU claims NRAS must report as `true`.
const REQUIRED_GPU_CLAIMS: [&str; 16] = [
    "x-nvidia-gpu-arch-check",
    "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
    "x-nvidia-gpu-attestation-report-parsed",
    "x-nvidia-gpu-attestation-report-nonce-match",
    "x-nvidia-gpu-attestation-report-signature-verified",
    "x-nvidia-gpu-driver-rim-fetched",
    "x-nvidia-gpu-driver-rim-schema-validated",
    "x-nvidia-gpu-driver-rim-signature-verified",
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-driver-rim-measurements-available",
    "x-nvidia-gpu-vbios-rim-fetched",
    "x-nvidia-gpu-vbios-rim-schema-validated",
    "x-nvidia-gpu-vbios-rim-signature-verified",
    "x-nvidia-gpu-vbios-rim-version-match",
    "x-nvidia-gpu-vbios-rim-measurements-available",
    "x-nvidia-gpu-vbios-index-no-conflict",
];

/// Per-GPU certificate chains NRAS must report as valid and unrevoked.
const REQUIRED_GPU_CERT_CHAINS: [&str; 3] = [
    "x-nvidia-gpu-attestation-report-cert-chain",
    "x-nvidia-gpu-driver-rim-cert-chain",
    "x-nvidia-gpu-vbios-rim-cert-chain",
];

fn verify_nvidia_nras_jwt_with_jwks(
    token: &str,
    jwks: &Value,
    expected_nonce: &str,
    expected_issuer: &str,
    expected_claims_version: &str,
    now_secs: u64,
) -> Result<Value> {
    let (_, claims) = verify_jwt_signature(token, jwks)?;
    let issuer = string_claim(&claims, "iss")?;
    if issuer != expected_issuer {
        return Err(Reject::Gpu(format!(
            "NRAS JWT issuer {issuer} does not match expected issuer {expected_issuer}"
        )));
    }
    let nonce = string_claim(&claims, "eat_nonce")?;
    if nonce != expected_nonce {
        return Err(Reject::Gpu(
            "NRAS JWT nonce does not match expected nonce".into(),
        ));
    }
    let claims_version = string_claim(&claims, "x-nvidia-ver")?;
    if claims_version != expected_claims_version {
        return Err(Reject::Gpu(format!(
            "NRAS JWT claims version {claims_version} does not match requested version {expected_claims_version}"
        )));
    }
    let overall = claims
        .get("x-nvidia-overall-att-result")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            Reject::Gpu("NRAS JWT missing x-nvidia-overall-att-result boolean claim".into())
        })?;
    if !overall {
        return Err(Reject::Gpu(
            "NRAS JWT overall attestation result is false".into(),
        ));
    }
    validate_time_claims(&claims, now_secs)?;

    Ok(claims)
}

/// Verify a compact ES384 JWT against the JWKS and return its key id and claims.
fn verify_jwt_signature(token: &str, jwks: &Value) -> Result<(String, Value)> {
    let mut parts = token.splitn(4, '.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Reject::Gpu("NRAS token is not a compact JWT".into()));
    };
    let header_bytes = base64url_decode(header, "JWT header")?;
    let claims_bytes = base64url_decode(claims, "JWT claims")?;
    let signature = base64url_decode(signature, "JWT signature")?;
    if signature.len() != 96 {
        return Err(Reject::Gpu(format!(
            "NRAS ES384 signature has wrong size: {} bytes",
            signature.len()
        )));
    }

    let jwt: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| gpu_error("invalid JWT header"))?;
    if jwt.alg != "ES384" {
        return Err(Reject::Gpu(format!("unsupported NRAS JWT alg {}", jwt.alg)));
    }
    let key_id = jwt
        .kid
        .filter(|kid| !kid.is_empty())
        .ok_or_else(|| Reject::Gpu("NRAS JWT header is missing kid".into()))?;
    let jwk = select_jwk(jwks, &key_id)?;
    let public_key = p384_public_key_from_jwk(jwk)?;
    let signing_input = format!("{header}.{claims}");
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, public_key)
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| Reject::Gpu("NRAS JWT signature is invalid".into()))?;
    Ok((
        key_id,
        serde_json::from_slice(&claims_bytes).map_err(|_| gpu_error("invalid JWT claims"))?,
    ))
}

/// Appraise the detached per-GPU tokens against the verified overall claims.
fn verify_gpu_tokens(
    overall_claims: &Value,
    gpu_tokens: &BTreeMap<String, String>,
    jwks: &Value,
    expected_nonce: &str,
    expected_issuer: &str,
    now_secs: u64,
) -> Result<Vec<VerifiedNvidiaGpu>> {
    let submods = overall_claims
        .get("submods")
        .and_then(Value::as_object)
        .filter(|submods| !submods.is_empty())
        .ok_or_else(|| Reject::Gpu("NRAS overall token attests no GPU submodules".into()))?;
    let declared: BTreeSet<&str> = submods.keys().map(String::as_str).collect();
    let detached: BTreeSet<&str> = gpu_tokens.keys().map(String::as_str).collect();
    if declared != detached {
        return Err(Reject::Gpu(
            "NRAS per-GPU tokens do not match the submodules the overall token signs".into(),
        ));
    }
    let mut gpus = Vec::with_capacity(gpu_tokens.len());
    let mut identities = BTreeSet::new();
    for (module, token) in gpu_tokens {
        let fail = |reason: String| Reject::Gpu(format!("NRAS {module} token: {reason}"));
        let expected_digest = submodule_sha256(&submods[module])
            .ok_or_else(|| fail("overall token carries no SHA-256 digest for it".into()))?;
        let actual_digest = hex::encode(sha256(token.as_bytes()));
        if !actual_digest.eq_ignore_ascii_case(expected_digest) {
            return Err(fail(
                "does not match the digest the overall token signs".into(),
            ));
        }
        let (_, claims) =
            verify_jwt_signature(token, jwks).map_err(|error| fail(error.to_string()))?;
        let ueid = appraise_gpu_claims(&claims, expected_nonce, expected_issuer, now_secs)
            .map_err(fail)?;
        if !identities.insert(ueid.clone()) {
            return Err(fail("repeats another GPU's device identity".into()));
        }
        gpus.push(VerifiedNvidiaGpu {
            module: module.clone(),
            ueid,
            hardware_model: optional_text(&claims, "hwmodel"),
            driver_version: optional_text(&claims, "x-nvidia-gpu-driver-version"),
            vbios_version: optional_text(&claims, "x-nvidia-gpu-vbios-version"),
        });
    }
    Ok(gpus)
}

/// Check one GPU's signed claims; returns its device identity.
fn appraise_gpu_claims(
    claims: &Value,
    expected_nonce: &str,
    expected_issuer: &str,
    now_secs: u64,
) -> std::result::Result<String, String> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss") != Some(expected_issuer) {
        return Err("issuer is not the expected NRAS issuer".into());
    }
    if text("eat_nonce") != Some(expected_nonce) {
        return Err("eat_nonce does not match the expected nonce".into());
    }
    validate_time_claims(claims, now_secs).map_err(|error| error.to_string())?;
    if text("measres") != Some("success") {
        return Err("measres is not success".into());
    }
    for name in REQUIRED_GPU_CLAIMS {
        if claims.get(name).and_then(Value::as_bool) != Some(true) {
            return Err(format!("{name} is not true"));
        }
    }
    for name in REQUIRED_GPU_CERT_CHAINS {
        let chain = claims
            .get(name)
            .filter(|chain| chain.is_object())
            .ok_or_else(|| format!("{name} is missing"))?;
        let flag = |key: &str| chain.get(key).and_then(Value::as_bool) == Some(true);
        if chain.get("x-nvidia-cert-status").and_then(Value::as_str) != Some("valid")
            || chain
                .get("x-nvidia-cert-ocsp-status")
                .and_then(Value::as_str)
                != Some("good")
            || !flag("x-nvidia-cert-ocsp-nonce-matches")
            || !flag("x-nvidia-cert-ocsp-response-valid")
            || chain
                .get("x-nvidia-cert-revocation-reason")
                .is_some_and(|reason| !reason.is_null())
        {
            return Err(format!("{name} is not valid and unrevoked"));
        }
    }
    if claims.get("secboot").and_then(Value::as_bool) != Some(true) {
        return Err("secure boot is not enabled".into());
    }
    if !text("dbgstat").is_some_and(|status| status.eq_ignore_ascii_case("disabled")) {
        return Err("debug status is not disabled".into());
    }
    if claims
        .get("x-nvidia-attestation-warning")
        .is_some_and(|warning| !warning.is_null())
    {
        return Err("carries an attestation warning".into());
    }
    if claims
        .get("x-nvidia-mismatch-measurement-records")
        .is_some_and(|records| !records.is_null() && !records.as_array().is_some_and(Vec::is_empty))
    {
        return Err("carries mismatched measurement records".into());
    }
    let ueid = text("ueid")
        .filter(|ueid| !ueid.is_empty())
        .ok_or("has no device identity (ueid)")?;
    Ok(ueid.to_owned())
}

fn optional_text(claims: &Value, name: &str) -> Option<String> {
    claims.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// The hex digest of a `["DIGEST", ["SHA-256", <hex>]]` submodule entry.
fn submodule_sha256(entry: &Value) -> Option<&str> {
    let entry = entry.as_array().filter(|entry| entry.len() == 2)?;
    if entry[0].as_str()? != "DIGEST" {
        return None;
    }
    let digest = entry[1].as_array().filter(|digest| digest.len() == 2)?;
    if digest[0].as_str()? != "SHA-256" {
        return None;
    }
    digest[1].as_str().filter(|hex| hex.len() == 64)
}

fn select_jwk<'a>(jwks: &'a Value, kid: &str) -> Result<&'a Value> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| Reject::Gpu("NRAS JWKS has no keys".into()))?;
    let mut matching = keys
        .iter()
        .filter(|key| key.get("kid").and_then(Value::as_str) == Some(kid));
    match (matching.next(), matching.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => Err(Reject::Gpu(format!("NRAS JWKS has no key for kid {kid}"))),
        (Some(_), Some(_)) => Err(Reject::Gpu(format!(
            "NRAS JWKS has more than one key for kid {kid}"
        ))),
    }
}

fn p384_public_key_from_jwk(jwk: &Value) -> Result<Vec<u8>> {
    if jwk.get("kty").and_then(Value::as_str) != Some("EC") {
        return Err(Reject::Gpu("NRAS JWK is not an EC key".into()));
    }
    if jwk.get("crv").and_then(Value::as_str) != Some("P-384") {
        return Err(Reject::Gpu("NRAS JWK is not a P-384 key".into()));
    }
    if let Some(alg) = jwk.get("alg").and_then(Value::as_str) {
        if alg != "ES384" {
            return Err(Reject::Gpu(format!("NRAS JWK alg {alg} is not ES384")));
        }
    }
    if jwk.get("use").is_some_and(|usage| usage != "sig") {
        return Err(Reject::Gpu("NRAS JWK is not a signing key".into()));
    }
    let x = base64url_decode(string_claim(jwk, "x")?, "JWK x coordinate")?;
    let y = base64url_decode(string_claim(jwk, "y")?, "JWK y coordinate")?;
    if x.len() != 48 || y.len() != 48 {
        return Err(Reject::Gpu(
            "NRAS P-384 JWK coordinates must be 48 bytes".into(),
        ));
    }
    let mut public_key = Vec::with_capacity(97);
    public_key.push(0x04);
    public_key.extend_from_slice(&x);
    public_key.extend_from_slice(&y);
    Ok(public_key)
}

fn string_claim<'a>(claims: &'a Value, name: &str) -> Result<&'a str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Reject::Gpu(format!("NRAS JWT missing {name} claim")))
}

/// Validate the signed validity window against the caller's P13 time.
fn validate_time_claims(claims: &Value, now_secs: u64) -> Result<()> {
    let time_claim = |name: &str| -> Result<Option<u64>> {
        match claims.get(name) {
            None => Ok(None),
            Some(claim) => claim
                .as_u64()
                .map(Some)
                .ok_or_else(|| Reject::Gpu(format!("NRAS JWT {name} claim is not an integer"))),
        }
    };
    let exp = time_claim("exp")?.ok_or_else(|| Reject::Gpu("NRAS JWT missing exp claim".into()))?;
    for name in ["nbf", "iat"] {
        if let Some(claim) = time_claim(name)? {
            if claim > now_secs {
                return Err(Reject::Gpu(format!(
                    "NRAS JWT {name} claim is not valid at current time"
                )));
            }
        }
    }
    if exp <= now_secs {
        return Err(Reject::Gpu(
            "NRAS JWT exp claim is not valid at current time".into(),
        ));
    }
    Ok(())
}

fn base64url_decode(value: &str, field: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| Reject::Gpu(format!("{field} is not base64url: {error}")))
}

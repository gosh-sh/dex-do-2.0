// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{
    base64, certificate_spki, check_evidence, check_route, gpu, near, parse_capture, sha256,
    Appraisal, CaptureRoute, Reject, Result, TdxPolicy, Trust, Verified,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha384};

pub struct RedpillPolicy<'a> {
    pub route: CaptureRoute<'a>,
    pub gateway: TdxPolicy<'a>,
    pub model_instance: TdxPolicy<'a>,
    pub model_endpoint: &'a str,
    pub gateway_key_provider: &'a [u8],
    pub model_key_provider: &'a [u8],
    pub nras_jwks: &'a Value,
    pub gpu_count: usize,
    pub gpu_model: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    provider: String,
    route_id: String,
    evidence_family: String,
    requested_model: String,
    policy_digest: String,
    request_nonce: String,
    evidence_endpoint: String,
    live_tls_spki_sha256: String,
    live_tls_leaf_certificate_der_base64: String,
    gateway_report: Value,
    session: Value,
    session_id: String,
    gpu_attestation: Option<gpu::Capture>,
}

pub fn appraise_redpill_aci(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::RedpillAci(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    check_route(input, &policy.route)?;
    let capture: Capture = parse_capture(input.evidence)?;
    if capture.schema != "confidential-inference.redpill-aci-live.v1"
        || capture.evidence_family != "redpill_aci_verified_tls"
        || capture.provider != "redpill"
    {
        return Err(Reject::Schema);
    }
    policy.route.check_capture(
        &capture.requested_model,
        &capture.evidence_endpoint,
        &capture.route_id,
        &capture.policy_digest,
    )?;
    input.challenge(&capture.request_nonce)?;
    let leaf = base64(&capture.live_tls_leaf_certificate_der_base64)?;
    if input.peer_certificate().is_some_and(|peer| peer != leaf) {
        return Err(Reject::Certificate);
    }
    let spki = certificate_spki(&leaf, input.now_seconds)?;
    if capture.live_tls_spki_sha256 != hex::encode(spki) {
        return Err(Reject::Certificate);
    }
    let gateway = authenticate_gateway(&capture, policy, &spki, input.now_seconds)?;
    let session = authenticate_session(&capture, policy, input)?;
    check_session_time(&capture.session, gateway, input.now_seconds)?;

    let gpu = capture.gpu_attestation.ok_or(Reject::MissingGpu)?;
    let payload = field(&session.0, "/nvidia_payload")?.as_bytes();
    if gpu.payload_sha256.as_deref() != Some(digest(payload).as_str())
        || gpu
            .raw_payload_base64
            .as_deref()
            .map(base64)
            .transpose()?
            .as_deref()
            != Some(payload)
    {
        return Err(Reject::Key);
    }
    gpu.appraise(
        &session.1,
        policy.nras_jwks,
        policy.gpu_count,
        policy.gpu_model,
        input.now_seconds,
    )?;

    // The pinned protocol does not authenticate that the detached GPUs
    // are co-located with the appraised CPU's exact plaintext path.
    Err(input.unproved(Reject::MissingRedpillRouteProof))
}

fn authenticate_gateway(
    capture: &Capture,
    policy: &RedpillPolicy<'_>,
    spki: &[u8; 32],
    now_seconds: u64,
) -> Result<u64> {
    let report = &capture.gateway_report;
    if field(report, "/api_version")? != "aci/1" || field(report, "/attestation/tee_type")? != "tdx"
    {
        return Err(Reject::Schema);
    }
    let keyset = report
        .pointer("/attestation/workload_keyset")
        .ok_or(Reject::Key)?;
    let keyset_digest = jcs_digest(keyset)?;
    if keyset_digest != field(report, "/workload_keyset_digest")? {
        return Err(Reject::Key);
    }
    let statement = format!(
        "{{\"keyset_digest\":\"{keyset_digest}\",\"nonce\":\"{}\",\"purpose\":\"aci.report_data.v1\"}}",
        capture.request_nonce,
    );
    let statement_hash = sha256(statement.as_bytes());
    let quote = decode_hex(field(report, "/attestation/evidence/quote")?)?;
    let gateway = policy.gateway.appraise(&quote, now_seconds)?;
    if gateway.report_data[..32] != statement_hash
        || gateway.report_data[32..] != [0; 32]
        || field(report, "/attestation/report_data")? != hex::encode(statement_hash)
    {
        return Err(Reject::Challenge);
    }
    let host = policy.route.endpoint["https://".len()..]
        .split(['/', ':'])
        .next()
        .ok_or(Reject::Endpoint)?;
    let keys = keyset
        .get("tls_public_keys")
        .and_then(Value::as_array)
        .ok_or(Reject::Key)?;
    let fingerprint = hex::encode(spki);
    if !keys.iter().any(|key| {
        key.get("spki_sha256").and_then(Value::as_str) == Some(&fingerprint)
            && key.get("domain").and_then(Value::as_str) == Some(host)
    }) {
        return Err(Reject::Key);
    }
    check_compose(
        field(report, "/attestation/evidence/event_log")?,
        field(report, "/attestation/evidence/app_compose")?,
        &gateway.rtmrs[3],
        &gateway.mr_config_id,
        policy.gateway_key_provider,
    )?;
    keyset
        .get("not_after")
        .and_then(Value::as_u64)
        .ok_or(Reject::MissingRedpillSession)
}

fn authenticate_session(
    capture: &Capture,
    policy: &RedpillPolicy<'_>,
    input: &Appraisal<'_>,
) -> Result<(Value, [u8; 32])> {
    if field(&capture.session, "/api_version")? != "aci/1"
        || jcs_digest(&capture.session)?.strip_prefix("sha256:") != Some(&capture.session_id)
    {
        return Err(Reject::MissingRedpillSession);
    }
    if field(&capture.session, "/claims/extra/canonical_model_id")? != input.model {
        return Err(Reject::Model);
    }
    let endpoint = field(&capture.session, "/endpoint")?;
    if endpoint != policy.model_endpoint || !tee_market_api::canonical_endpoint(endpoint.as_bytes())
    {
        return Err(Reject::Endpoint);
    }

    let (header, bytes) = field(&capture.session, "/evidence/data")?
        .split_once(',')
        .ok_or(Reject::Malformed)?;
    if !header.starts_with("data:") || !header.ends_with(";base64") {
        return Err(Reject::Malformed);
    }
    let bytes = base64(bytes)?;
    if digest(&bytes) != field(&capture.session, "/evidence/digest")? {
        return Err(Reject::Key);
    }
    let model: Value = serde_json::from_slice(&bytes).map_err(|_| Reject::Malformed)?;
    let quote = policy.model_instance.appraise(
        &decode_hex(field(&model, "/intel_quote")?)?,
        input.now_seconds,
    )?;
    let tcb = model.pointer("/info/tcb_info").ok_or(Reject::Policy)?;
    let opened;
    let tcb = match tcb.as_str() {
        Some(text) => {
            opened = serde_json::from_str(text).map_err(|_| Reject::Malformed)?;
            &opened
        }
        None => tcb,
    };
    check_compose(
        field(&model, "/event_log")?,
        field(tcb, "/app_compose")?,
        &quote.rtmrs[3],
        &quote.mr_config_id,
        policy.model_key_provider,
    )?;

    let model_nonce: [u8; 32] = decode_hex(field(&model, "/request_nonce")?)?
        .try_into()
        .map_err(|_| Reject::Challenge)?;
    let signing_address = field(&model, "/signing_address")?;
    let addr: [u8; 20] = decode_hex(
        signing_address
            .strip_prefix("0x")
            .unwrap_or(signing_address),
    )?
    .try_into()
    .map_err(|_| Reject::Key)?;
    let fingerprint = field(&model, "/tls_cert_fingerprint")?;
    let peer: [u8; 32] = decode_hex(fingerprint)?
        .try_into()
        .map_err(|_| Reject::Certificate)?;
    near::check_binding(&quote.report_data, &addr, &peer, &model_nonce)?;
    let bindings = capture
        .session
        .get("channel_binding")
        .and_then(Value::as_array)
        .ok_or(Reject::Key)?;
    if !bindings.iter().any(|binding| {
        binding.get("type").and_then(Value::as_str) == Some("tls_spki_sha256")
            && binding.get("spki_sha256").and_then(Value::as_str) == Some(fingerprint)
            && binding.get("origin").and_then(Value::as_str) == Some(endpoint)
    }) {
        return Err(Reject::Key);
    }
    Ok((model, model_nonce))
}

fn check_session_time(session: &Value, key_expiry: u64, now: u64) -> Result<()> {
    let start = session
        .get("established_at")
        .and_then(Value::as_u64)
        .ok_or(Reject::MissingRedpillSession)?;
    let expiry = session
        .get("expires_at")
        .and_then(Value::as_u64)
        .ok_or(Reject::MissingRedpillSession)?;
    if now < start || now >= expiry.min(key_expiry) {
        return Err(Reject::MissingRedpillSession);
    }
    Ok(())
}

pub(crate) fn check_compose(
    event_log: &str,
    app_compose: &str,
    rtmr3: &[u8; 48],
    config: &[u8; 48],
    expected_key_provider: &[u8],
) -> Result<()> {
    #[derive(Deserialize)]
    struct Event {
        imr: u64,
        event_type: u32,
        event: String,
        event_payload: String,
        digest: String,
    }
    let events: Vec<Event> = serde_json::from_str(event_log).map_err(|_| Reject::Malformed)?;
    let mut replay = [0; 48];
    let mut compose = None;
    let mut key_provider = None;
    for event in events.iter().filter(|event| event.imr == 3) {
        let payload = decode_hex(&event.event_payload)?;
        let hash: [u8; 48] = Sha384::new()
            .chain_update(event.event_type.to_le_bytes())
            .chain_update(b":")
            .chain_update(event.event.as_bytes())
            .chain_update(b":")
            .chain_update(&payload)
            .finalize()
            .into();
        if !event.digest.is_empty() && decode_hex(&event.digest)? != hash {
            return Err(Reject::Measurement);
        }
        replay = Sha384::new()
            .chain_update(replay)
            .chain_update(hash)
            .finalize()
            .into();
        if event.event_type == 0x0800_0001 {
            let item = match event.event.as_str() {
                "compose-hash" => &mut compose,
                "key-provider" => &mut key_provider,
                _ => continue,
            };
            if item.replace(payload).is_some() {
                return Err(Reject::Measurement);
            }
        }
    }
    let digest = sha256(app_compose.as_bytes());
    if replay != *rtmr3
        || compose.as_deref() != Some(digest.as_slice())
        || expected_key_provider.is_empty()
        || key_provider.as_deref() != Some(expected_key_provider)
    {
        return Err(Reject::Measurement);
    }
    if *config != [0; 48]
        && (config[0] != 1 || config[1..33] != digest || config[33..].iter().any(|byte| *byte != 0))
    {
        return Err(Reject::Policy);
    }
    compose_policy(app_compose)
}

pub(crate) fn compose_policy(raw: &str) -> Result<()> {
    let compose: Value = serde_json::from_str(raw).map_err(|_| Reject::Malformed)?;
    if let Some(envs) = compose.get("allowed_envs") {
        let envs = envs.as_array().ok_or(Reject::RedpillCompose)?;
        for env in envs {
            let entry = env.as_str().ok_or(Reject::RedpillCompose)?;
            if entry
                .split_once(':')
                .map_or(entry, |(name, _)| name)
                .trim()
                .starts_with("DSTACK_")
            {
                return Err(Reject::RedpillCompose);
            }
        }
    }
    for (field, array_allowed) in [("init_script", true), ("pre_launch_script", false)] {
        let Some(value) = compose.get(field) else {
            continue;
        };
        let scripts = match value {
            Value::String(_) => std::slice::from_ref(value),
            Value::Array(values) if array_allowed => values.as_slice(),
            _ => return Err(Reject::RedpillCompose),
        };
        for script in scripts {
            let script = script
                .as_str()
                .ok_or(Reject::RedpillCompose)?
                .to_ascii_lowercase();
            if script.contains("authorized_keys") || script.contains(".ssh/") {
                return Err(Reject::RedpillCompose);
            }
        }
    }
    let docker = field(&compose, "/docker_compose_file").map_err(|_| Reject::RedpillCompose)?;
    let docker: serde_yaml::Value =
        serde_yaml::from_str(docker).map_err(|_| Reject::RedpillCompose)?;
    let services = docker
        .get("services")
        .and_then(serde_yaml::Value::as_mapping)
        .ok_or(Reject::RedpillCompose)?;
    if services.is_empty()
        || services.values().any(|service| {
            service.get("build").is_some()
                || !service
                    .get("image")
                    .and_then(serde_yaml::Value::as_str)
                    .and_then(|image| image.rsplit_once("@sha256:"))
                    .is_some_and(|(image, hash)| {
                        !image.is_empty() && hash.len() == 64 && decode_hex(hash).is_ok()
                    })
        })
    {
        return Err(Reject::RedpillCompose);
    }
    Ok(())
}

/// Independent checks for an original optional receipt under a previously
/// authenticated keyset and exact ACI session.
pub struct RedpillReceipt<'a> {
    pub id: &'a str,
    pub model: &'a str,
    pub session_id: &'a str,
    pub key_id: &'a str,
    pub receipt_key: &'a [u8; 32],
    pub keyset_digest: &'a str,
    pub established_at: u64,
    pub expires_at: u64,
    pub now_seconds: u64,
    pub request: &'a [u8],
    pub response: &'a [u8],
    pub stream: bool,
}

pub fn verify_redpill_aci_receipt(raw: &[u8], expected: &RedpillReceipt<'_>) -> Result<()> {
    #[derive(Deserialize)]
    struct Invoke {
        model: String,
    }

    check_evidence(raw)?;
    let mut receipt: Value = parse_capture(raw)?;
    let object = receipt.as_object_mut().ok_or(Reject::Receipt)?;
    let signature = object.remove("signature").ok_or(Reject::Receipt)?;
    let signature = decode_hex(signature.as_str().ok_or(Reject::Receipt)?)?;
    let signature = Signature::try_from(signature.as_slice()).map_err(|_| Reject::Receipt)?;
    let key = VerifyingKey::from_bytes(expected.receipt_key).map_err(|_| Reject::Receipt)?;
    let bytes = serde_json_canonicalizer::to_vec(&receipt).map_err(|_| Reject::Malformed)?;
    key.verify_strict(&bytes, &signature)
        .map_err(|_| Reject::Receipt)?;

    let request: Invoke =
        serde_json::from_slice(expected.request).map_err(|_| Reject::Malformed)?;
    let served = receipt
        .get("served_at")
        .and_then(Value::as_u64)
        .ok_or(Reject::Receipt)?;
    if request.model != expected.model
        || field(&receipt, "/api_version")? != "aci/1"
        || field(&receipt, "/receipt_id")? != expected.id
        || field(&receipt, "/key_id")? != expected.key_id
        || field(&receipt, "/workload_keyset_digest")? != expected.keyset_digest
        || served < expected.established_at
        || served > expected.now_seconds
        || served >= expected.expires_at
    {
        return Err(Reject::Receipt);
    }
    let events = receipt
        .get("event_log")
        .and_then(Value::as_array)
        .ok_or(Reject::Receipt)?;
    let mut events = events.as_slice().iter();
    let received = events.next().ok_or(Reject::Receipt)?;
    let returned = events.next_back().ok_or(Reject::Receipt)?;
    if field(received, "/type")? != "request.received"
        || field(received, "/body_hash")? != digest(expected.request)
        || field(returned, "/type")? != "response.returned"
        || field(returned, "/body_hash")? != digest(expected.response)
        || events.len() == 0
    {
        return Err(Reject::Receipt);
    }
    for event in events {
        if field(event, "/type")? != "upstream.verified"
            || field(event, "/result")? != "verified"
            || field(event, "/session_id")? != expected.session_id
            || event.get("required").and_then(Value::as_bool) != Some(true)
        {
            return Err(Reject::Receipt);
        }
    }
    if expected.stream && !exact_sse_terminal(expected.response) {
        return Err(Reject::Receipt);
    }
    Ok(())
}

fn exact_sse_terminal(raw: &[u8]) -> bool {
    let Ok(stream) = std::str::from_utf8(raw) else {
        return false;
    };
    let terminal = [
        ("data: [DONE]\n\n", "\n\n"),
        ("data: [DONE]\r\n\r\n", "\r\n\r\n"),
    ];
    let last_event = terminal.iter().any(|(suffix, separator)| {
        stream
            .strip_suffix(suffix)
            .is_some_and(|earlier| earlier.is_empty() || earlier.ends_with(separator))
    });
    last_event
        && stream
            .lines()
            .filter(|line| matches!(*line, "data: [DONE]" | "data:[DONE]"))
            .count()
            == 1
}

fn jcs_digest(value: &Value) -> Result<String> {
    let canonical = serde_json_canonicalizer::to_vec(value).map_err(|_| Reject::Malformed)?;
    Ok(digest(&canonical))
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha256(bytes)))
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    hex::decode(value).map_err(|_| Reject::Malformed)
}

fn field<'a>(value: &'a Value, path: &str) -> Result<&'a str> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .ok_or(Reject::Malformed)
}

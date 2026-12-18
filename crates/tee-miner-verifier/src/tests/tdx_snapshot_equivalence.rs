//! Preserve the original snapshot parser's error precedence and raw JSON bounds.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

fn legacy_restore(
    bytes: &[u8],
    policy: &TdxPolicy,
    now: u64,
) -> Result<PreparedTdxCollateral, VerifyError> {
    at_most(bytes.len(), MAX_CACHE_BYTES)?;
    tdx_policy_bounds(policy)?;
    let snapshot = serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedInput)?;
    let value: Value = serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedInput)?;
    if value["v"] != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    let leaf = value["pck_leaf_der"]
        .as_str()
        .ok_or(VerifyError::MalformedInput)?;
    at_most(leaf.len() / 2, MAX_CERT_BYTES)?;
    for name in ["ppid", "pce_id"] {
        let bytes = value["pck_identity"][name]
            .as_array()
            .ok_or(VerifyError::MalformedInput)?;
        at_most(bytes.len(), MAX_CERT_BYTES)?;
    }
    for name in ["tcb_info", "qe_identity"] {
        let encoded = serde_json::to_vec(&value[name]).unwrap();
        at_most(encoded.len(), MAX_CONFIG_BYTES)?;
    }
    QuoteVerifier::<RustCryptoConfig>::new_with_config(policy.root_ca_der.clone())
        .restore_collateral_from_trusted_snapshot(snapshot, now)
        .map_err(|_| VerifyError::InvalidTdxEvidence)
}

#[test]
fn canonical_and_noncanonical_snapshots_keep_raw_bounds_duplicates_and_error_precedence() {
    let call: crate::CachedVerificationCall = serde_json::from_str(include_str!(
        "../../../../bench/verifier/inputs/tdx/cached.json"
    ))
    .unwrap();
    let envelope: Value = serde_json::from_slice(&call.cache).unwrap();
    let raw = STANDARD
        .decode(envelope["backend"]["data"].as_str().unwrap())
        .unwrap();
    let text = std::str::from_utf8(&raw).unwrap();
    let value: Value = serde_json::from_slice(&raw).unwrap();
    let mut reordered = value.clone();
    let v = reordered.as_object_mut().unwrap().remove("v").unwrap();
    reordered.as_object_mut().unwrap().insert("v".into(), v);
    let reordered = serde_json::to_vec(&reordered).unwrap();
    assert_ne!(reordered, raw);
    let mut cases = vec![(raw.clone(), 0), (reordered, 0)];
    cases.push((format!("  {text} \n").into_bytes(), 0));
    cases.push((format!("{{\"v\":1,{}", &text[1..]).into_bytes(), 1));
    let key = "\"tcb_info\":{\"id\":";
    assert!(text.contains(key));
    cases.push((
        text.replacen(key, "\"tcb_info\":{\"id\":\"TDX\",\"id\":", 1)
            .into_bytes(),
        1,
    ));
    for name in ["tcb_info", "qe_identity"] {
        let mut changed = value.clone();
        changed[name]["ignored"] = json!("small");
        cases.push((serde_json::to_vec(&changed).unwrap(), 0));
        changed[name]["ignored"] = json!("X".repeat(MAX_CONFIG_BYTES + 1));
        cases.push((serde_json::to_vec(&changed).unwrap(), 2));
    }
    let mut changed = value.clone();
    changed["tcb_info"]["ignored"] = json!("");
    let encoded = serde_json::to_string(&changed).unwrap();
    let duplicate = format!(
        "\"ignored\":\"{}\",\"ignored\":\"\"",
        "X".repeat(MAX_CONFIG_BYTES + 1)
    );
    cases.push((
        encoded
            .replacen("\"ignored\":\"\"", &duplicate, 1)
            .into_bytes(),
        0,
    ));
    changed = value.clone();
    changed["v"] = json!(2);
    cases.push((serde_json::to_vec(&changed).unwrap(), 3));
    changed["tcb_info"]["id"] = json!(1);
    cases.push((serde_json::to_vec(&changed).unwrap(), 1));
    for (index, (bytes, expected)) in cases.into_iter().enumerate() {
        let normalize = |result: Result<PreparedTdxCollateral, VerifyError>| {
            result
                .map(|prepared| encode_collateral_snapshot(&prepared).unwrap())
                .map_err(|error| error as u16)
        };
        let original = normalize(legacy_restore(&bytes, &call.policy.tdx, 1_771_459_200));
        let actual = normalize(restore_collateral_snapshot(
            &bytes,
            &call.policy.tdx,
            1_771_459_200,
        ));
        assert_eq!(actual, original, "case {index}");
        assert_eq!(
            actual.as_ref().err().copied().unwrap_or(0),
            expected,
            "case {index}"
        );
        if expected == 0 {
            assert_eq!(actual.unwrap(), raw, "snapshot bytes, case {index}");
        }
    }
}

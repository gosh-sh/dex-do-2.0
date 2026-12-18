//! Genuine TDX collateral/cache stages and a real RustCrypto Config delegate.
//! These historical quotes do not qualify miner-bound admission or runtime cost.
use crate::{tdx, TcbPolicy, TdxPolicy, VerifyError};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use dcap_qvl::{
    configs::RustCryptoConfig, verify::QuoteVerifier, Policy, QuoteClaims, QuoteCollateralV3,
    TcbStatus,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[path = "../../../../tests/tee-verifier/dcap_counting.rs"]
mod counting;

struct Fixture {
    raw: &'static [u8],
    collateral: &'static str,
    policy: &'static str,
    claims: &'static str,
    now: u64,
}
const FIXTURES: [Fixture; 2] = [
    Fixture {
        raw: include_bytes!("../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote"),
        collateral: include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
        ),
        policy: include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_policy.json"
        ),
        claims: include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_claims.json"
        ),
        now: 1_752_919_234,
    },
    Fixture {
        raw: include_bytes!("../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex"),
        collateral: include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_collateral.json"
        ),
        policy: include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_policy.json"
        ),
        claims: include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_claims.json"
        ),
        now: 1_794_008_710,
    },
];
fn collateral(f: &Fixture) -> QuoteCollateralV3 {
    serde_json::from_str(f.collateral).unwrap()
}
fn policy(f: &Fixture) -> TdxPolicy {
    serde_json::from_str(f.policy).unwrap()
}
fn expected(f: &Fixture) -> Value {
    serde_json::from_str(f.claims).unwrap()
}
fn code<T>(result: std::result::Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("invalid TDX cache/evidence admitted"),
    }
}
fn exact_claims(f: &Fixture, claims: &QuoteClaims) {
    assert_eq!(serde_json::to_value(claims).unwrap(), expected(f));
}

fn selected_leaf(f: &Fixture) -> Vec<u8> {
    // Independent PEM decoding only. The exact prescribed selection prefers
    // explicit external collateral; otherwise the quote carries the chain.
    let c = collateral(f);
    let source = c
        .pck_certificate_chain
        .as_ref()
        .map(|v| v.as_bytes())
        .unwrap_or(f.raw);
    let begin = b"-----BEGIN CERTIFICATE-----";
    let end = b"-----END CERTIFICATE-----";
    let start = source
        .windows(begin.len())
        .position(|w| w == begin)
        .unwrap()
        + begin.len();
    let tail = &source[start..];
    let finish = tail.windows(end.len()).position(|w| w == end).unwrap();
    STANDARD
        .decode(
            tail[..finish]
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        )
        .unwrap()
}

#[test]
#[allow(
    clippy::type_complexity,
    reason = "Explicit types freeze the private TDX cache-stage seam."
)]
fn private_tdx_preparation_restore_and_warm_signatures_are_exact() {
    let _: fn(
        &[u8],
        &QuoteCollateralV3,
        &TdxPolicy,
        u64,
    ) -> std::result::Result<tdx::PreparedTdxCollateral, VerifyError> = tdx::prepare_collateral;
    let _: fn(&tdx::PreparedTdxCollateral) -> std::result::Result<Vec<u8>, VerifyError> =
        tdx::encode_collateral_snapshot;
    let _: fn(
        &[u8],
        &TdxPolicy,
        u64,
    ) -> std::result::Result<tdx::PreparedTdxCollateral, VerifyError> =
        tdx::restore_collateral_snapshot;
    let _: fn(
        &[u8],
        &tdx::PreparedTdxCollateral,
        &TdxPolicy,
        &TcbPolicy,
        u64,
    ) -> std::result::Result<QuoteClaims, VerifyError> = tdx::verify_quote_cached;
}

#[test]
fn both_genuine_tdx_factories_and_restored_hits_preserve_all_independent_claims() {
    for f in &FIXTURES {
        let policy = policy(f);
        let prepared = tdx::prepare_collateral(f.raw, &collateral(f), &policy, f.now).unwrap();
        let bytes = tdx::encode_collateral_snapshot(&prepared).unwrap();
        let again = tdx::prepare_collateral(f.raw, &collateral(f), &policy, f.now).unwrap();
        assert_eq!(bytes, tdx::encode_collateral_snapshot(&again).unwrap());
        let restored = tdx::restore_collateral_snapshot(&bytes, &policy, f.now).unwrap();
        assert_eq!(bytes, tdx::encode_collateral_snapshot(&restored).unwrap());
        let tcb = TcbPolicy { rules: vec![] };
        exact_claims(
            f,
            &tdx::verify_quote(f.raw, &collateral(f), &policy, &tcb, f.now).unwrap(),
        );
        exact_claims(
            f,
            &tdx::verify_quote_cached(f.raw, &prepared, &policy, &tcb, f.now).unwrap(),
        );
        exact_claims(
            f,
            &tdx::verify_quote_cached(f.raw, &restored, &policy, &tcb, f.now).unwrap(),
        );
    }
}

#[test]
fn snapshot_is_reader_pruned_and_preserves_exact_authenticated_metadata() {
    for f in &FIXTURES {
        let p = policy(f);
        let prepared = tdx::prepare_collateral(f.raw, &collateral(f), &p, f.now).unwrap();
        let encoded = tdx::encode_collateral_snapshot(&prepared).unwrap();
        let snapshot: Value = serde_json::from_slice(&encoded).unwrap();
        let mut names = snapshot
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        names.sort_unstable();
        let mut expected_names = vec![
            "v",
            "root_ca_hash",
            "root_key_id",
            "tcb_info",
            "qe_identity",
            "pck_leaf_der",
            "pck_identity",
            "dates",
            "root_ca_crl_number",
            "pck_crl_number",
            "verified_at",
            "expires_at",
        ];
        expected_names.sort_unstable();
        assert_eq!(names, expected_names);
        let claims = expected(f);
        assert_eq!(snapshot["v"], 1);
        assert_eq!(
            snapshot["root_ca_hash"],
            hex::encode(Sha256::digest(&p.root_ca_der))
        );
        let expected_root_key = claims["platform"]["root_key_id"]
            .as_array()
            .unwrap()
            .iter()
            .map(|byte| u8::try_from(byte.as_u64().unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(expected_root_key.len(), 48);
        assert_eq!(snapshot["root_key_id"], hex::encode(expected_root_key));
        assert_eq!(snapshot["pck_leaf_der"], hex::encode(selected_leaf(f)));
        assert_eq!(snapshot["pck_identity"], claims["platform"]["pck"]);
        assert_eq!(
            snapshot["root_ca_crl_number"],
            claims["platform"]["root_ca_crl_num"]
        );
        assert_eq!(
            snapshot["pck_crl_number"],
            claims["platform"]["pck_crl_num"]
        );
        assert_eq!(snapshot["verified_at"], f.now);
        assert_eq!(snapshot["expires_at"], claims["earliest_expiration_date"]);
        assert_eq!(
            snapshot["dates"],
            json!({"all":{
                "earliest_issue":claims["earliest_issue_date"],"latest_issue":claims["latest_issue_date"],"earliest_expiration":claims["earliest_expiration_date"]
            },"qe_identity":{
                "earliest_issue":claims["qe_iden_earliest_issue_date"],"latest_issue":claims["qe_iden_latest_issue_date"],"earliest_expiration":claims["qe_iden_earliest_expiration_date"]
            }})
        );
        let input = collateral(f);
        let original_tcb: Value = serde_json::from_str(&input.tcb_info).unwrap();
        let original_qe: Value = serde_json::from_str(&input.qe_identity).unwrap();
        assert_eq!(
            snapshot["tcb_info"]["tcbLevels"].as_array().unwrap().len(),
            original_tcb["tcbLevels"].as_array().unwrap().len()
        );
        assert_eq!(
            snapshot["qe_identity"]["tcbLevels"]
                .as_array()
                .unwrap()
                .len(),
            original_qe["tcbLevels"].as_array().unwrap().len()
        );
        assert!(encoded.len() <= crate::MAX_CACHE_BYTES);
    }
}

#[test]
fn restored_or_prepared_objects_recheck_current_root_and_interval_on_every_quote() {
    for f in &FIXTURES {
        let p = policy(f);
        let prepared = tdx::prepare_collateral(f.raw, &collateral(f), &p, f.now).unwrap();
        let bytes = tdx::encode_collateral_snapshot(&prepared).unwrap();
        let restored = tdx::restore_collateral_snapshot(&bytes, &p, f.now).unwrap();
        let expires = expected(f)["earliest_expiration_date"].as_u64().unwrap();
        for now in [f.now - 1, expires, expires + 1] {
            assert_eq!(code(tdx::restore_collateral_snapshot(&bytes, &p, now)), 7);
            assert_eq!(
                code(tdx::verify_quote_cached(
                    f.raw,
                    &prepared,
                    &p,
                    &TcbPolicy { rules: vec![] },
                    now
                )),
                7
            );
            assert_eq!(
                code(tdx::verify_quote_cached(
                    f.raw,
                    &restored,
                    &p,
                    &TcbPolicy { rules: vec![] },
                    now
                )),
                7
            );
        }
        let mut wrong_root = p;
        wrong_root.root_ca_der =
            include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der").to_vec();
        assert_eq!(
            code(tdx::restore_collateral_snapshot(&bytes, &wrong_root, f.now)),
            7
        );
        assert_eq!(
            code(tdx::verify_quote_cached(
                f.raw,
                &prepared,
                &wrong_root,
                &TcbPolicy { rules: vec![] },
                f.now
            )),
            7
        );
    }
}

#[test]
fn factory_is_collateral_only_and_warm_signature_and_live_policy_checks_remain() {
    let f = &FIXTURES[0];
    let mut p = policy(f);
    p.modules.clear();
    let mut invalid_signature = f.raw.to_vec();
    invalid_signature[60] ^= 1;
    let prepared = tdx::prepare_collateral(&invalid_signature, &collateral(f), &p, f.now).unwrap();
    assert_eq!(
        code(tdx::verify_quote_cached(
            &invalid_signature,
            &prepared,
            &p,
            &TcbPolicy { rules: vec![] },
            f.now
        )),
        7
    );
    assert_eq!(
        code(tdx::verify_quote_cached(
            f.raw,
            &prepared,
            &p,
            &TcbPolicy { rules: vec![] },
            f.now
        )),
        9
    );
    let mut bad_collateral = collateral(f);
    bad_collateral.root_ca_crl[0] ^= 1;
    assert_eq!(
        code(tdx::prepare_collateral(f.raw, &bad_collateral, &p, f.now)),
        7
    );
}

#[test]
fn cached_effective_pck_rejects_a_real_signer_change_and_keeps_external_precedence() {
    let first = &FIXTURES[0];
    let other = &FIXTURES[1];
    assert_ne!(
        expected(first)["platform"]["pck"]["ppid"],
        expected(other)["platform"]["pck"]["ppid"]
    );
    let prepared =
        tdx::prepare_collateral(first.raw, &collateral(first), &policy(first), first.now).unwrap();
    assert_eq!(
        code(tdx::verify_quote_cached(
            other.raw,
            &prepared,
            &policy(first),
            &TcbPolicy { rules: vec![] },
            first.now
        )),
        7
    );
    // The newer fixture explicitly selects external PCK collateral. A changed
    // redundant embedded PEM is not a different effective signer or proof.
    assert!(collateral(other).pck_certificate_chain.is_some());
    let prepared =
        tdx::prepare_collateral(other.raw, &collateral(other), &policy(other), other.now).unwrap();
    let mut redundant = other.raw.to_vec();
    let marker = b"-----BEGIN CERTIFICATE-----";
    let mut index = redundant
        .windows(marker.len())
        .position(|v| v == marker)
        .unwrap()
        + marker.len();
    while redundant[index].is_ascii_whitespace() {
        index += 1;
    }
    redundant[index] = if redundant[index] == b'M' { b'N' } else { b'M' };
    let tcb = TcbPolicy { rules: vec![] };
    exact_claims(
        other,
        &tdx::verify_quote(
            &redundant,
            &collateral(other),
            &policy(other),
            &tcb,
            other.now,
        )
        .unwrap(),
    );
    exact_claims(
        other,
        &tdx::verify_quote_cached(&redundant, &prepared, &policy(other), &tcb, other.now).unwrap(),
    );
}

#[test]
fn snapshot_restoration_is_strict_bounded_and_cannot_accept_old_claims_or_raw_bundles() {
    let f = &FIXTURES[0];
    let p = policy(f);
    let prepared = tdx::prepare_collateral(f.raw, &collateral(f), &p, f.now).unwrap();
    let bytes = tdx::encode_collateral_snapshot(&prepared).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    for name in [
        "collateral",
        "tcb_info_path",
        "root_ca_der",
        "report",
        "verified",
        "signature_valid",
    ] {
        let mut changed = value.clone();
        changed[name] = json!(true);
        assert_eq!(
            code(tdx::restore_collateral_snapshot(
                &serde_json::to_vec(&changed).unwrap(),
                &p,
                f.now
            )),
            1
        );
    }
    let mut version = value.clone();
    version["v"] = json!(2);
    assert_eq!(
        code(tdx::restore_collateral_snapshot(
            &serde_json::to_vec(&version).unwrap(),
            &p,
            f.now
        )),
        3
    );
    let raw = std::str::from_utf8(&bytes).unwrap();
    let duplicate = format!("{{\"v\":1,{}", &raw[1..]);
    assert_eq!(
        code(tdx::restore_collateral_snapshot(
            duplicate.as_bytes(),
            &p,
            f.now
        )),
        1
    );
    assert_eq!(
        code(tdx::restore_collateral_snapshot(
            &vec![b'!'; crate::MAX_CACHE_BYTES + 1],
            &p,
            f.now
        )),
        2
    );
    for name in ["pck_leaf_der", "ppid", "pce_id"] {
        let mut changed = value.clone();
        if name == "pck_leaf_der" {
            changed[name] = json!("00".repeat(crate::MAX_CERT_BYTES + 1));
        } else {
            changed["pck_identity"][name] = json!(vec![0_u8; crate::MAX_CERT_BYTES + 1]);
        }
        assert_eq!(
            code(tdx::restore_collateral_snapshot(
                &serde_json::to_vec(&changed).unwrap(),
                &p,
                f.now
            )),
            2,
            "child {name}"
        );
    }
    for name in ["tcb_info", "qe_identity"] {
        let mut changed = value.clone();
        changed[name]["tcbLevels"][0]["advisoryIDs"] =
            json!(["X".repeat(crate::MAX_CONFIG_BYTES + 1)]);
        assert_eq!(
            code(tdx::restore_collateral_snapshot(
                &serde_json::to_vec(&changed).unwrap(),
                &p,
                f.now
            )),
            2,
            "parsed table {name}"
        );
    }
}

struct ReferencePolicy;
impl Policy for ReferencePolicy {
    fn validate(&self, claims: &QuoteClaims) -> Result<()> {
        ensure!(claims.tcb.status == TcbStatus::UpToDate, "reference status");
        ensure!(claims.tcb.advisory_ids.is_empty(), "reference advisories");
        Ok(())
    }
}

#[test]
fn actual_signature_delegate_proves_restoration_is_zero_and_hits_keep_only_quote_crypto() {
    for f in &FIXTURES {
        let root = policy(f).root_ca_der;
        let counter = QuoteVerifier::<counting::CountingConfig>::new_with_config(root.clone());
        counting::take_calls();
        let cold = counter
            .verify_with_policy(f.raw, collateral(f), f.now, &ReferencePolicy)
            .unwrap();
        let cold_calls = counting::take_calls();
        let control = QuoteVerifier::<RustCryptoConfig>::new_with_config(root.clone())
            .verify_with_policy(f.raw, collateral(f), f.now, &ReferencePolicy)
            .unwrap();
        exact_claims(f, &cold);
        exact_claims(f, &control);
        // Cold count is independently recorded against the unmodified published
        // crate. The set comparison below observes actual verifier inputs.
        assert_eq!(cold_calls.len(), 9);
        let prepared = counter
            .prepare_collateral(f.raw, &collateral(f), f.now)
            .unwrap();
        let preparation_calls = counting::take_calls();
        let snapshot = prepared.snapshot();
        let restored = counter
            .restore_collateral_from_trusted_snapshot(snapshot, f.now)
            .unwrap();
        assert!(
            counting::take_calls().is_empty(),
            "restore repeated signature crypto"
        );
        exact_claims(
            f,
            &counter
                .verify_with_policy_cached(f.raw, &prepared, f.now, &ReferencePolicy)
                .unwrap(),
        );
        let hit_calls = counting::take_calls();
        assert_eq!(
            hit_calls.len(),
            2,
            "fresh QE-report and quote signatures remain"
        );
        exact_claims(
            f,
            &counter
                .verify_with_policy_cached(f.raw, &restored, f.now, &ReferencePolicy)
                .unwrap(),
        );
        assert_eq!(counting::take_calls(), hit_calls);
        assert!(hit_calls.iter().all(|call| cold_calls.contains(call)));
        assert!(
            preparation_calls
                .iter()
                .all(|call| !hit_calls.contains(call)),
            "preparation authenticated a carrier report"
        );
        let collateral_calls = cold_calls
            .iter()
            .filter(|call| !hit_calls.contains(call))
            .collect::<Vec<_>>();
        assert_eq!(collateral_calls.len(), 7);
        assert!(
            collateral_calls
                .iter()
                .all(|call| preparation_calls.contains(call)),
            "preparation omitted original collateral crypto"
        );
        assert!(
            hit_calls
                .iter()
                .all(|call| !preparation_calls.contains(call)),
            "cache hit repeated collateral crypto"
        );
        assert!(preparation_calls.len() >= collateral_calls.len());
        let mut invalid = f.raw.to_vec();
        invalid[60] ^= 1;
        assert!(counter
            .verify_with_policy_cached(&invalid, &restored, f.now, &ReferencePolicy)
            .is_err());
        assert_eq!(
            counting::take_calls().len(),
            2,
            "new quote signature was not authenticated"
        );
        // A cache miss/new unauthenticated bundle must not reuse the old result.
        let mut bad = collateral(f);
        bad.root_ca_crl[0] ^= 1;
        assert!(counter.prepare_collateral(f.raw, &bad, f.now).is_err());
        counting::take_calls();
    }
}

//! P8, P17: the seller program follows the parameters contract and the
//! verifier contract's code selections. All events are explicit local
//! test doubles, never market contracts.
use super::{
    clock_tests::{event, ready, refusing, wallets, TestClock},
    support::*,
    *,
};

fn signs_length(actions: &[Action], length: u32) -> bool {
    actions.iter().any(|action| {
        matches!(action, Action::SignOffer { body, .. } if read_rates(&body["rates"]).context_length() == length)
    })
}

/// P8, T §4: a model that the miner's discovery no longer lists for the
/// granted endpoint withdraws its offers at once; no network list is read.
#[test]
fn p8_an_undiscovered_model_withdraws_its_offers_at_once() {
    let mut s = ready();
    let mut current = status(256, 4, true);
    current["profiles"][PROVIDER]["models"] = json!([]);
    s.update_status(current).unwrap();
    let calls = wallets(&mut s);
    assert!(calls
        .iter()
        .any(|call| call.method == "withdraw" && call.to == BOOK));
}

/// P8, T §9.4: an endpoint whose grant the operator revoked has no profile
/// in the miner's status, and its offers are withdrawn at once.
#[test]
fn p8_a_revoked_endpoint_withdraws_its_models_at_once() {
    let mut s = ready();
    let mut current = status(256, 4, true);
    current["profiles"] = json!({});
    s.update_status(current).unwrap();
    let calls = wallets(&mut s);
    assert!(calls
        .iter()
        .any(|call| call.method == "withdraw" && call.to == BOOK));
}

/// P2, P8: a changed actual context length is offered at once; a configured
/// bound at most the known limit is offered instead, and one above it is not
/// offered.
#[test]
fn p8_a_changed_context_length_is_offered_at_once() {
    let mut s = ready();
    let mut unbounded = config();
    unbounded["models"][MODEL][PROVIDER]["context_length"] = json!(null);
    s.configure(&serde_json::to_vec(&unbounded).unwrap())
        .unwrap();
    let mut current = status(256, 4, true);
    current["profiles"][PROVIDER]["context_lengths"][MODEL] = json!(200);
    s.update_status(current).unwrap();
    assert!(signs_length(&s.tick(), 200));
    let mut s = ready();
    let mut bounded = config();
    bounded["models"][MODEL][PROVIDER]["context_length"] = json!(100);
    s.configure(&serde_json::to_vec(&bounded).unwrap()).unwrap();
    assert!(signs_length(&s.tick(), 100));
    let mut s = ready();
    bounded["models"][MODEL][PROVIDER]["context_length"] = json!(CONTEXT_LENGTH + 1);
    s.configure(&serde_json::to_vec(&bounded).unwrap()).unwrap();
    assert!(wallets(&mut s)
        .iter()
        .any(|call| call.method == "withdraw" && call.to == BOOK));
}

/// P8: a new `config` offers its new prices at once and withdraws a model no
/// longer in `models`.
#[test]
fn p8_a_new_config_offers_new_prices_and_withdraws_a_dropped_model_at_once() {
    let mut s = ready();
    let mut changed = config();
    changed["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(s.tick().iter().any(|action| {
        matches!(action, Action::SignOffer { body, .. } if read_rates(&body["rates"]).lines[0].price == 2_000_000)
    }));
    let mut dropped = config();
    dropped["models"] = json!({});
    s.configure(&serde_json::to_vec(&dropped).unwrap()).unwrap();
    // The pending signature of the new prices never becomes an offer.
    let calls = wallets(&mut s);
    assert!(calls.iter().all(|call| call.method != "sell"));
    let mut s = ready();
    s.configure(&serde_json::to_vec(&dropped).unwrap()).unwrap();
    assert!(wallets(&mut s)
        .iter()
        .any(|call| call.method == "withdraw" && call.to == BOOK));
}

fn admitted(actions: Vec<Action>) -> Vec<Value> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Admitted { body } => Some(body),
            _ => None,
        })
        .collect()
}
pub(super) fn select(s: &mut Seller, at: u64, critical: bool) {
    let (wasm, data) = selected(at, critical);
    assert!(s.verifier_executable(&wasm));
    event(s, VERIFIER, "tee.code.selected", data);
}
fn release() -> Value {
    json!({"release_id":hex::encode([1u8;32]),"platform":"tdx",
        "measurements_sha256":hex::encode([0x81u8;32])})
}
/// A chain read at `at_s` seconds after `NOW`, with the guest clock and the
/// newest block at that time.
/// The market's values give the view's freshness bound (T §10.13).
fn read_at(s: &mut Seller, at_s: u64) {
    let ms = NOW * 1000 + at_s * 1000;
    s.1 .0.store(ms, SeqCst);
    s.0.check_clock(ms, &s.1).unwrap();
    with_market(s);
}
fn with_market(s: &mut Seller) {
    if s.0.program().market.is_none() {
        let market = json!({"market":market()});
        event(s, PARAMETERS, "tee.params.market", market);
    }
}
/// P17, T §10.13: `critical_at` is the latest `effective_at` at or before
/// chain time among the critical verifier changes of the miner's
/// platform; `chain_time` is the newest block, `valid_until` the next known
/// critical change, and the view names the current code selection.
#[test]
fn p17_the_admitted_body_carries_critical_at() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    for (scope, effective_at, critical) in [
        ("tdx:*:*", NOW - 100, 1),
        ("tdx:00906ed50000:example", NOW - 50, 1),
        // Not critical, of another platform, or not passed yet.
        ("tdx:*:*", NOW - 10, 0),
        ("snp:Milan:*", NOW - 5, 1),
        ("tdx:*:*", NOW + 100, 1),
    ] {
        if scope.starts_with("tdx:") {
            select(&mut s, effective_at, critical == 1);
        }
    }
    let bodies = admitted(s.tick());
    assert_eq!(
        bodies.last(),
        Some(&json!({"releases":[{"release_id":hex::encode([1u8;32]),
            "measurements_sha256":hex::encode([0x81u8;32]),"retire_at":null}],
            "critical_at":NOW - 50,"transfer_critical_at":NOW - 50,"chain_time":NOW,
            "valid_until":NOW + 100,"policy_selection":hex::encode([1u8; 32])}))
    );
}

/// T §10.13, P17: `valid_until` is the earliest known upcoming retirement or
/// critical change, exclusive, and `null` when none is known: no finite cutoff
/// is invented. Every native u64 keeps its exact integer, above 2^53 - 1 too.
#[test]
fn t10_13_valid_until_is_the_earliest_actual_cutoff_or_null() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    let body = admitted(s.tick()).pop().unwrap();
    assert_eq!(body["valid_until"], Value::Null, "no known cutoff");
    let retire_at = (1u64 << 53) + 1;
    event(
        &mut s,
        RELEASES,
        "tee.release.retiring",
        json!({"release_id":hex::encode([1u8;32]),"retire_at":retire_at}),
    );
    let body = admitted(s.tick()).pop().unwrap();
    assert_eq!(body["valid_until"].as_u64(), Some(retire_at));
    assert_eq!(body["releases"][0]["retire_at"].as_u64(), Some(retire_at));
    let text = serde_json::to_string(&body).unwrap();
    assert!(
        text.contains(&format!("\"valid_until\":{retire_at}")),
        "{text}"
    );
    event(
        &mut s,
        RELEASES,
        "tee.release.retiring",
        json!({"release_id":hex::encode([1u8;32]),"retire_at":NOW + 1}),
    );
    let body = admitted(s.tick()).pop().unwrap();
    assert_eq!(body["valid_until"], NOW + 1);
}

/// K4, T §10.13: a successful code selection replaces the historical notices;
/// without its authenticated `tee.policy.v1` opening the unresolved selection
/// clears the transfer authority once and no view is sent, so no handoff is
/// permitted.
#[test]
fn k4_a_selection_without_its_opening_sends_no_view() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    assert_eq!(admitted(s.tick()).len(), 1);
    event(
        &mut s,
        VERIFIER,
        "tee.code.selected",
        json!({"selected_code_id":hex::encode([7u8;32]),"code_hash":hex::encode([8u8;32])}),
    );
    assert_eq!(admitted(s.tick()), [json!({"release_view":null})]);
    // Not even at the next admission, which otherwise sends a new view.
    let mut next = release();
    next["release_id"] = json!(hex::encode([2u8; 32]));
    event(&mut s, RELEASES, "tee.release.admitted", next);
    assert!(admitted(s.tick()).is_empty());
}

/// K4, T §15: the exact public verifier executable of the approved release,
/// available before owner binding, opens the selection of its code hash,
/// whether it comes before or after the selection; another code opens nothing.
#[test]
fn k4_the_release_verifier_executable_opens_the_selection_of_its_code_hash() {
    let json =
        br#"{"critical":false,"current":{},"effective_at":"1","previous":{},"scope":"tdx:*:*"}"#;
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut segment = b"tee.policy.v1\0".to_vec();
    segment.extend((json.len() as u32).to_le_bytes());
    segment.extend(json);
    let mut data = vec![1, 0, 0x41, 0, 0x0b, segment.len() as u8];
    data.extend(&segment);
    wasm.extend([11, data.len() as u8]);
    wasm.extend(&data);
    let code_hash = hex::encode(blake3::hash(&wasm).as_bytes());
    let selected = |s: &mut Seller, hash: &str| {
        event(
            s,
            VERIFIER,
            "tee.code.selected",
            json!({"selected_code_id":hex::encode([7u8;32]),"code_hash":hash}),
        )
    };
    for executable_first in [true, false] {
        let mut s = test_seller();
        read_at(&mut s, 0);
        event(&mut s, RELEASES, "tee.release.admitted", release());
        let empty = b"\0asm\x01\0\0\0";
        assert!(!s.verifier_executable(empty), "no record");
        if executable_first {
            assert!(s.verifier_executable(&wasm));
            selected(&mut s, &hex::encode(blake3::hash(empty).as_bytes()));
            let cleared = [json!({"release_view":null})];
            assert_eq!(admitted(s.tick()), cleared, "another code hash");
            selected(&mut s, &code_hash);
            // K4, P17: a critical change of an earlier selection still counts, so no view goes out
            // before the code of every earlier selection is read.
            assert!(admitted(s.tick()).is_empty(), "its code is not read");
            assert!(!s.verifier_executable(empty), "no record");
        } else {
            selected(&mut s, &code_hash);
            let cleared = [json!({"release_view":null})];
            assert_eq!(admitted(s.tick()), cleared, "no opening yet");
            assert!(s.verifier_executable(&wasm));
        }
        let body = admitted(s.tick()).pop().expect("a view");
        assert_eq!(body["policy_selection"], hex::encode([7u8; 32]));
    }
}

/// A WASM whose one data segment holds `record`, or whose custom section does.
pub(super) fn executable(record: &[u8], custom: bool) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    if custom {
        wasm.extend([0, record.len() as u8 + 2, 1, b'x']);
        wasm.extend(record);
        return wasm;
    }
    let mut data = vec![1, 0, 0x41, 0, 0x0b, record.len() as u8];
    data.extend(record);
    wasm.extend([11, data.len() as u8]);
    wasm.extend(&data);
    wasm
}
pub(super) fn policy_record(json: &[u8]) -> Vec<u8> {
    let mut record = b"tee.policy.v1\0".to_vec();
    record.extend((json.len() as u32).to_le_bytes());
    record.extend(json);
    record
}
/// A canonical critical `tdx` opening effective at `NOW + 50`.
fn critical_opening() -> Vec<u8> {
    let at = NOW + 50;
    format!(r#"{{"critical":true,"current":{{}},"effective_at":"{at}","previous":{{}},"scope":"tdx:*:*"}}"#).into_bytes()
}

/// M §3.1: a notice cannot manufacture a selection.
#[test]
fn an_unused_notice_grants_no_authority() {
    let mut s = test_seller();
    s.0.program().selection = None;
    read_at(&mut s, 0);
    event(
        &mut s,
        VERIFIER,
        "tee.policy",
        json!({"scope":"tdx:*:*","critical":1,"effective_at":NOW-1}),
    );
    assert!(admitted(s.tick())
        .iter()
        .all(|body| body["release_view"].is_null()));
    assert!(s.0.program().critical.is_empty());
}

/// T §15: the openings of the current and the previous selection stay, one supplied for a later
/// selection waits for it, and an older one is dropped.
#[test]
fn t15_only_the_still_required_policy_openings_stay() {
    let wasm: Vec<_> = (1..=4)
        .map(|at| {
            let json = format!(
                r#"{{"critical":false,"current":{{}},"effective_at":"{at}","previous":{{}},"scope":"tdx:*:*"}}"#
            );
            executable(&policy_record(json.as_bytes()), false)
        })
        .collect();
    let code: Vec<_> = wasm.iter().map(|w| *blake3::hash(w).as_bytes()).collect();
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    for wasm in &wasm {
        assert!(s.verifier_executable(wasm));
    }
    // The third selection takes the second code again, the fifth returns to it.
    for (selected, kept) in [
        (0, vec![0, 1, 2, 3]),
        (1, vec![0, 1, 2, 3]),
        (1, vec![0, 1, 2, 3]),
        (2, vec![1, 2, 3]),
        (1, vec![1, 2, 3]),
        (3, vec![1, 3]),
    ] {
        let id = hex::encode([selected as u8 + 1; 32]);
        let code_hash = hex::encode(code[selected]);
        event(
            &mut s,
            VERIFIER,
            "tee.code.selected",
            json!({"selected_code_id":id,"code_hash":code_hash}),
        );
        let body = admitted(s.tick()).pop().expect("a view");
        assert_eq!(body["policy_selection"], id);
        let program = s.0.program();
        let stays = |i: &usize| {
            program
                .openings
                .contains_key(&crate::daughter_chain::package(&code[*i]))
        };
        assert_eq!((0..4).filter(stays).collect::<Vec<_>>(), kept);
    }
}

/// K4, T §15: the network gives the earlier selections again after a missing event. The current one
/// stays and keeps its opening.
#[test]
fn k4_earlier_selections_read_again_keep_the_current_one_open() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    let selections: Vec<_> = [10, 20, 30].map(|at| selected(at, false)).into();
    for (wasm, _) in &selections {
        assert!(s.verifier_executable(wasm));
    }
    for read in 0..2 {
        for (order, (_, data)) in selections.iter().enumerate() {
            s.observe(crate::Event {
                chain_order: order.to_string(),
                id: format!("selection-{order}").into_bytes(),
                source: VERIFIER,
                name: "tee.code.selected".into(),
                data: data.clone(),
                block_time: NOW + order as u64,
            })
            .unwrap();
        }
        let program = s.0.program();
        let (id, _, opening) = program.selection.as_ref().unwrap();
        assert_eq!(json!(hex::encode(id)), selections[2].1["selected_code_id"]);
        assert!(
            opening.is_some(),
            "read {read}: the current policy stays open"
        );
    }
}

/// K4, P17: a missing event of an earlier selection comes after the current one has opened. The
/// release view is cleared until the code of that selection is read, and then has its critical change.
/// The same event again clears nothing.
#[test]
fn k4_a_late_earlier_selection_clears_the_view_until_its_code_is_read() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    let select = |s: &mut Seller, order: &str, data: Value| {
        s.observe(crate::Event {
            chain_order: order.into(),
            id: order.into(),
            source: VERIFIER,
            name: "tee.code.selected".into(),
            data,
            block_time: NOW,
        })
        .unwrap();
        admitted(s.tick()).pop()
    };
    let (current, later) = selected(NOW - 20, false);
    let (missing, earlier) = selected(NOW - 30, true);
    assert!(s.verifier_executable(&current));
    let view = select(&mut s, "2", later).expect("a view");
    assert_eq!(view["critical_at"], 0);
    let cleared = select(&mut s, "1", earlier.clone());
    assert_eq!(cleared, Some(json!({"release_view":null})));
    assert!(s.verifier_executable(&missing));
    let view = admitted(s.tick()).pop().expect("a view");
    assert_eq!(view["critical_at"], NOW - 30);
    assert_eq!(view["transfer_critical_at"], NOW - 30);
    s.0.program().openings.clear();
    assert_eq!(select(&mut s, "1", earlier), None);
    assert!(s.0.program().selection.as_ref().unwrap().2.is_some());
}

/// K4, P17, T §15: a successful native selection that reuses an existing
/// blob, opened by the release executable available before owner binding
/// and with no historical `tee.policy` notice, applies the previous rule
/// before its critical `effective_at` and the current one from it.
#[test]
fn k4_the_opened_current_selection_sets_the_critical_cutoff_without_a_notice() {
    let wasm = executable(&policy_record(&critical_opening()), false);
    let code_hash = hex::encode(blake3::hash(&wasm).as_bytes());
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    assert!(s.verifier_executable(&wasm));
    event(
        &mut s,
        VERIFIER,
        "tee.code.selected",
        json!({"selected_code_id":hex::encode([7u8;32]),"code_hash":code_hash}),
    );
    let body = admitted(s.tick()).pop().expect("a view");
    assert_eq!(
        body["critical_at"], 0,
        "the previous rule before the cutoff"
    );
    assert_eq!(body["valid_until"], NOW + 50);
    read_at(&mut s, 50);
    let body = admitted(s.tick()).pop().expect("a view at the cutoff");
    assert_eq!(body["critical_at"], NOW + 50);
    assert_eq!(body["transfer_critical_at"], NOW + 50);
    assert_eq!(body["policy_selection"], hex::encode([7u8; 32]));
}

/// K4, Extensions X12: a verifier that was never upgraded runs the code of its
/// deploy, whose selection and policy count like those of an upgrade, and the
/// first upgrade supersedes it. The deploy of another account, or one whose
/// input the chain read could not prove, selects nothing.
#[test]
fn x12_the_deploy_of_the_verifier_is_its_first_code_selection() {
    const INIT: &str = crate::daughter_chain::ACCOUNT_INIT;
    let wasm = executable(&policy_record(&critical_opening()), false);
    let code_hash = hex::encode(blake3::hash(&wasm).as_bytes());
    let selection =
        |id: u8| json!({"selected_code_id":hex::encode([id; 32]),"code_hash":code_hash});
    let seller = || {
        let mut s = test_seller();
        read_at(&mut s, 0);
        event(&mut s, RELEASES, "tee.release.admitted", release());
        assert!(s.verifier_executable(&wasm));
        s
    };
    let mut s = seller();
    event(&mut s, VERIFIER, INIT, selection(5));
    let body = admitted(s.tick()).pop().expect("a view");
    assert_eq!(body["policy_selection"], hex::encode([5u8; 32]));
    assert_eq!(body["valid_until"], NOW + 50, "the policy of the deploy");
    event(&mut s, VERIFIER, "tee.code.selected", selection(7));
    let body = admitted(s.tick()).pop().expect("a view");
    assert_eq!(body["policy_selection"], hex::encode([7u8; 32]));

    for (source, data) in [(RELEASES, selection(5)), (VERIFIER, Value::Null)] {
        let mut s = seller();
        let deploy = crate::Event {
            chain_order: String::new(),
            id: b"deploy".to_vec(),
            source,
            name: INIT.into(),
            data,
            block_time: NOW,
        };
        assert_eq!(s.observe(deploy).is_ok(), source == RELEASES);
        let body = admitted(s.tick()).pop().expect("a view");
        assert_eq!(body["policy_selection"], hex::encode([1u8; 32]));
    }
}

/// K4: wrong bytes for the selected code hash, a record only in a custom
/// section, and an opening of another platform open nothing: the selection
/// stays unresolved and no view is sent.
#[test]
fn k4_wrong_bytes_a_custom_record_or_another_platform_leave_the_selection_unresolved() {
    let wasm = executable(&policy_record(&critical_opening()), false);
    let code_hash = hex::encode(blake3::hash(&wasm).as_bytes());
    let mut wrong = wasm.clone();
    *wrong.last_mut().unwrap() ^= 1;
    let custom = executable(&policy_record(&critical_opening()), true);
    let snp =
        br#"{"critical":true,"current":{},"effective_at":"1","previous":{},"scope":"snp:*:*"}"#;
    let snp = executable(&policy_record(snp), false);
    for (bytes, hash) in [
        (&wrong, code_hash.clone()),
        (&custom, hex::encode(blake3::hash(&custom).as_bytes())),
        (&snp, hex::encode(blake3::hash(&snp).as_bytes())),
    ] {
        let mut s = test_seller();
        read_at(&mut s, 0);
        event(&mut s, RELEASES, "tee.release.admitted", release());
        s.verifier_executable(bytes);
        event(
            &mut s,
            VERIFIER,
            "tee.code.selected",
            json!({"selected_code_id":hex::encode([7u8;32]),"code_hash":hash}),
        );
        assert_eq!(admitted(s.tick()), [json!({"release_view":null})]);
        read_at(&mut s, 60);
        assert!(admitted(s.tick()).is_empty());
    }
}

/// T §10.13, K3: the body carries the `retire_at` of a `tee.release.retiring` event of an
/// admitted release, on every platform; a later event replaces the cutoff.
#[test]
fn t10_13_the_admitted_body_carries_the_retire_at_of_the_retiring_event() {
    for platform in ["tdx", "snp"] {
        let mut s = test_seller();
        s.0.identities.platform = platform.into();
        read_at(&mut s, 0);
        let mut admitted_release = release();
        admitted_release["platform"] = json!(platform);
        event(&mut s, RELEASES, "tee.release.admitted", admitted_release);
        for retire_at in [NOW + 100, NOW + 50] {
            event(
                &mut s,
                RELEASES,
                "tee.release.retiring",
                json!({"release_id":hex::encode([1u8;32]),"retire_at":retire_at}),
            );
            let bodies = admitted(s.tick());
            assert_eq!(
                bodies.last().map(|body| body["releases"].clone()),
                Some(json!([{"release_id":hex::encode([1u8;32]),
                    "measurements_sha256":hex::encode([0x81u8;32]),"retire_at":retire_at}])),
                "{platform}"
            );
        }
    }
}

/// K4: incomplete code selections are malformed.
#[test]
fn p17_a_malformed_selection_is_refused() {
    let mut s = ready();
    for data in [
        json!({"selected_code_id":hex::encode([1;32])}),
        json!({"code_hash":"00"}),
    ] {
        let error = s
            .observe(Event {
                chain_order: String::new(),
                id: data.to_string().into_bytes(),
                source: VERIFIER,
                name: "tee.code.selected".into(),
                data,
                block_time: NOW,
            })
            .unwrap_err();
        assert_eq!(error.code, "malformed");
    }
}

/// T §4, M P2: a model ID of 128 visible ASCII bytes in the accepted
/// `config` is sold on its own K1 book.
#[test]
fn t4_a_long_ascii_config_model_is_accepted() {
    let long = "m".repeat(128);
    let mut s = Seller::new(
        Identities {
            wallet: WALLET,
            wallet_address: SELLER_WALLET,
            miner: miner_key(),
            tls_spki_sha256: TLS,
            parameters: PARAMETERS,
            verifier: VERIFIER,
            book: books(&[(&long, BOOK)]),
            releases: RELEASES,
            platform: "tdx".into(),
        },
        Fees {
            rent_per_day: RENT_PER_DAY,
            payout: 3,
            invoice_report: 0,
            work: 0,
            deploy: DEPLOY_FEE,
        },
    )
    .unwrap();
    let mut config = config();
    config["models"] = json!({&long: config["models"][MODEL].take()});
    s.configure(&serde_json::to_vec(&config).unwrap()).unwrap();
    assert_eq!(s.0.book_model(&BOOK), Some(long));
}

/// K4: only the configured verifier can select its code.
#[test]
fn p17_a_selection_from_another_source_is_ignored() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    let (wasm, data) = selected(NOW - 1, true);
    assert!(s.verifier_executable(&wasm));
    for source in [PARAMETERS, RELEASES, BOOK] {
        event(&mut s, source, "tee.code.selected", data.clone());
    }
    assert_eq!(admitted(s.tick())[0]["critical_at"], 0);
}

/// P17: without a deal and an offer, a critical change whose `effective_at`
/// passes is sent at once; the observation before it refreshes the unchanged
/// view (T §10.13).
#[test]
fn p17_a_critical_change_is_sent_once_its_effective_at_passes() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    select(&mut s, NOW + 3, true);
    s.tick();
    read_at(&mut s, 2);
    assert_eq!(admitted(s.tick())[0]["critical_at"], 0);
    read_at(&mut s, 3);
    let bodies = admitted(s.tick());
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0]["critical_at"], NOW + 3);
}

/// P17, T §10.13: the body is sent at a start and at each ordinary
/// successful P13 observation, even if unchanged; a tick without a new
/// observation sends nothing.
#[test]
fn p17_the_admitted_body_is_sent_at_each_successful_observation() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    assert_eq!(admitted(s.tick()).len(), 1, "at the start");
    let mut sent = Vec::new();
    for at_s in 1..=30 {
        read_at(&mut s, at_s);
        match at_s {
            5 => select(&mut s, NOW + 900, false),
            10 => select(&mut s, NOW - 1, false),
            15 => {
                let mut other = release();
                other["platform"] = json!("snp");
                event(&mut s, RELEASES, "tee.release.admitted", other);
            }
            20 => event(&mut s, RELEASES, "tee.release.admitted", release()),
            _ => {}
        }
        if !admitted(s.tick()).is_empty() {
            sent.push(at_s);
        }
        assert!(admitted(s.tick()).is_empty(), "no new observation");
    }
    assert_eq!(sent, (1..=30).collect::<Vec<_>>());
}

/// P17: the body is sent whatever the event view's lag, with no chain read
/// too, while the last setting of the guest clock succeeded.
#[test]
fn p17_the_admitted_body_does_not_wait_for_the_event_view() {
    let mut s = ready();
    event(&mut s, RELEASES, "tee.release.admitted", release());
    let bodies = admitted(s.0.tick(NOW + 3600, 3_600_000));
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0]["releases"].as_array().unwrap().len(), 1);
}

/// P13, P17: no body is sent while a setting of the guest clock has failed,
/// and the block it could not be set to is not the chain time of
/// `critical_at` once a later setting succeeds.
#[test]
fn p17_no_body_after_a_failed_setting_and_that_block_is_not_chain_time() {
    let mut s = ready();
    event(&mut s, RELEASES, "tee.release.admitted", release());
    select(&mut s, NOW + 50, true);
    // A block 100 s ahead that the guest clock cannot be set to.
    let clock = refusing();
    clock.ms.store(NOW * 1000 + 1000, SeqCst);
    let error = s.0.check_clock((NOW + 100) * 1000, &clock).unwrap_err();
    assert_eq!(error.code, "not_ready");
    // T §10.13: the failed synchronization clears the transfer authority, once.
    assert_eq!(admitted(s.tick()), [json!({"release_view":null})]);
    assert!(admitted(s.tick()).is_empty());
    // A later block that the guest clock can be set to ends the failure.
    s.1 .0.store(NOW * 1000 + 1500, SeqCst);
    s.0.check_clock(NOW * 1000 + 2000, &s.1).unwrap();
    let bodies = admitted(s.tick());
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0]["critical_at"], 0);
}

/// P17, P13: the state `Runtime::start` creates keeps the newest block of
/// the start's reads, so when the kept read came from a lagging node the
/// first tick after the start sends no body below the one the start
/// delivered.
#[test]
fn p17_the_started_state_keeps_the_newest_block_of_the_start_reads() {
    let clock = TestClock::default();
    let (wasm, data) = selected(NOW + 5, true);
    let critical = || Event {
        chain_order: String::new(),
        id: b"critical".to_vec(),
        source: VERIFIER,
        name: "tee.code.selected".into(),
        data: data.clone(),
        block_time: NOW,
    };
    // The start's view: a read with the block at NOW + 10 s and a critical
    // change effective at NOW + 5 s, whose body the miner refuses; the next
    // read comes from a lagging node.
    let mut view = test_seller();
    with_market(&mut view);
    assert!(view.verifier_executable(&wasm));
    assert!(view.verifier_executable(&wasm));
    clock.ms.store(NOW * 1000, SeqCst);
    view.0
        .apply_update((NOW + 10) * 1000, vec![critical()], &clock)
        .unwrap();
    assert_eq!(
        admitted(view.0.tick(clock.now_ms() / 1000, 0))[0]["critical_at"],
        NOW + 5
    );
    view.0.admitted_failed();
    view.0
        .apply_update((NOW + 1) * 1000, Vec::new(), &clock)
        .unwrap();
    let delivered = admitted(view.0.tick(clock.now_ms() / 1000, 0)).remove(0);
    assert_eq!(delivered["critical_at"], NOW + 5);
    // The state the start creates, with the kept read and all its events.
    let mut s = test_seller();
    with_market(&mut s);
    assert!(s.verifier_executable(&wasm));
    s.0.clock_started(&view.0);
    let _ = s.0.apply_update((NOW + 1) * 1000, vec![critical()], &clock);
    s.0.admitted_delivered(delivered);
    assert_eq!(
        admitted(s.0.tick(clock.now_ms() / 1000, 0)),
        Vec::<Value>::new()
    );
}

/// P8, P10: a `tee.offer.deleted` without `signed_at` is malformed; only that
/// event is skipped and the rest of its chain read is applied.
#[test]
fn p8_a_deletion_without_signed_at_is_malformed_and_skipped_alone() {
    let mut s = ready();
    let wallet = hex::encode(SELLER_WALLET);
    let deleted = |id: &[u8], data: Value| Event {
        chain_order: String::new(),
        id: id.to_vec(),
        source: BOOK,
        name: "tee.offer.deleted".into(),
        data,
        block_time: NOW,
    };
    let signs = |s: &mut Seller| {
        s.tick()
            .iter()
            .any(|action| matches!(action, Action::SignOffer { .. }))
    };
    let error = s
        .observe(deleted(
            b"alone",
            json!({"seller_wallet":wallet,"provider":hex::encode(provider_digest(PROVIDER))}),
        ))
        .unwrap_err();
    assert_eq!(error.code, "malformed");
    assert!(!signs(&mut s), "the offer stays");
    let clock = TestClock::default();
    clock.ms.store(NOW * 1000 + 1000, SeqCst);
    s.0.apply_update(
        NOW * 1000 + 1000,
        vec![
            deleted(b"bad", json!({"seller_wallet":wallet,"provider":hex::encode(provider_digest(PROVIDER))})),
            deleted(b"good", json!({"seller_wallet":wallet,"provider":hex::encode(provider_digest(PROVIDER)),"miner_pubkey":hex::encode(miner_key()),"signed_at":NOW})),
        ],
        &clock,
    )
    .unwrap();
    assert!(
        signs(&mut s),
        "the deletion with its signed_at ends the offer"
    );
}

/// P4: the `hw_identity` of an SNP machine whose `CHIP_ID` is 64 bytes
/// `chip`, as the core's `HardwareIdentity` in compact JSON.
fn snp_hw(chip: u8) -> String {
    let chip_id = hex::encode([chip; 64]);
    format!(r#"{{"kind":"snp","chip_id":"{chip_id}","key_type":"vcek"}}"#)
}
/// P4, T §22: the hash of that machine's `CHIP_ID`.
fn snp_hash(chip: u8) -> [u8; 32] {
    Sha256::digest([chip; 64]).into()
}
const THIS: u8 = 0xaa;
const OTHER: u8 = 0xbb;
/// A `tee.verified` from `source` with the key `miner` and the `hw_identity`
/// field `hw`.
fn observe_verified(
    s: &mut Seller,
    source: [u8; 64],
    miner: [u8; 32],
    hw: Value,
) -> Result<(), SellerError> {
    static ID: AtomicU64 = AtomicU64::new(1);
    let mut data = json!({"wallet":hex::encode(SELLER_WALLET),
        "miner_pubkey":hex::encode(miner),"expires_at":NOW + 90_000});
    if !hw.is_null() {
        data["hw_identity"] = hw;
    }
    s.observe(Event {
        chain_order: String::new(),
        id: [
            b"verified".as_slice(),
            &ID.fetch_add(1, SeqCst).to_be_bytes(),
        ]
        .concat(),
        source,
        name: "tee.verified".into(),
        data,
        block_time: NOW,
    })
}
/// The verifier contract's passed report of this miner on the machine `chip`.
fn verified(s: &mut Seller, chip: u8) {
    observe_verified(s, VERIFIER, miner_key(), json!(snp_hw(chip))).unwrap();
}
/// The wallet's registration of this miner.
fn registered(s: &mut Seller) {
    event(
        s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW, NOW + 90_000),
    );
}
/// The wallet's `tee.machine` for the machine `hash` in `epoch`.
fn machine(s: &mut Seller, hash: [u8; 32], epoch: u64) {
    event(
        s,
        SELLER_WALLET,
        "tee.machine",
        json!({"hw_identity":hex::encode(hash),"nitro_epoch":epoch}),
    );
}
/// Whether the next tick asks for a `challenge`, which is then answered by no
/// one.
fn asks(s: &mut Seller) -> bool {
    let asked = wallets(s).iter().any(|call| call.method == "challenge");
    s.0.program().challenge_at = None;
    asked
}
/// P4: a seller registered on the machine `THIS` with the wallet's
/// `tee.machine` of epoch 5.
fn registered_on_this() -> Seller {
    let mut s = ready();
    verified(&mut s, THIS);
    machine(&mut s, snp_hash(THIS), 5);
    registered(&mut s);
    assert!(!asks(&mut s));
    s
}

/// P4: a `tee.machine` of the wallet that names this hardware asks for a new
/// registration, unless the registration used that hardware and
/// `nitro_epoch`; another hardware's asks for none.
#[test]
fn p4_a_machine_of_a_new_epoch_registers_this_hardware_again() {
    let mut s = registered_on_this();
    machine(&mut s, snp_hash(THIS), 5);
    assert!(!asks(&mut s), "the same hardware and epoch");
    machine(&mut s, snp_hash(OTHER), 6);
    assert!(!asks(&mut s), "another hardware");
    machine(&mut s, snp_hash(THIS), 6);
    assert!(asks(&mut s), "a new epoch");
    assert!(asks(&mut s), "until the registration that used it");
    registered(&mut s);
    assert!(!asks(&mut s));
}

/// P4: the first `tee.machine` of this hardware after a registration that
/// used none asks for a new registration.
#[test]
fn p4_the_first_machine_of_this_hardware_registers_it() {
    let mut s = ready();
    verified(&mut s, THIS);
    registered(&mut s);
    assert!(!asks(&mut s));
    machine(&mut s, snp_hash(THIS), 5);
    assert!(asks(&mut s));
}

/// P4: the machine that a registration used is the wallet's newest
/// `tee.machine` before its `tee.registration`, also when the miner's first
/// report comes after it.
#[test]
fn p4_the_machine_read_before_the_first_report_is_the_one_used() {
    let mut s = ready();
    machine(&mut s, snp_hash(THIS), 5);
    verified(&mut s, THIS);
    registered(&mut s);
    assert!(!asks(&mut s));
    machine(&mut s, snp_hash(THIS), 6);
    assert!(asks(&mut s));
}

/// P4: a registration whose wallet has another machine's `tee.machine`, that
/// of the `proven_hw` (W3), keeps the one that an earlier registration used.
#[test]
fn p4_a_registration_with_another_machines_event_keeps_the_machine_used() {
    let mut s = registered_on_this();
    machine(&mut s, snp_hash(OTHER), 9);
    registered(&mut s);
    assert!(!asks(&mut s));
    machine(&mut s, snp_hash(THIS), 5);
    assert!(!asks(&mut s), "the hardware and epoch used before");
    machine(&mut s, snp_hash(THIS), 9);
    assert!(asks(&mut s));
}

/// P4: this hardware is that of the latest `tee.verified` of this platform's
/// verifier contract with this miner's key: another source's or key's report
/// names none, and a later one of this key moves it.
#[test]
fn p4_the_hardware_is_that_of_the_latest_report_of_this_key() {
    let mut s = registered_on_this();
    observe_verified(&mut s, RELEASES, miner_key(), json!(snp_hw(OTHER))).unwrap();
    observe_verified(&mut s, VERIFIER, [0x44; 32], json!(snp_hw(OTHER))).unwrap();
    machine(&mut s, snp_hash(OTHER), 6);
    assert!(!asks(&mut s));
    verified(&mut s, OTHER);
    assert!(asks(&mut s));
}

/// P4: only the seller wallet's `tee.machine` counts; a malformed one is
/// refused.
#[test]
fn p4_only_the_wallets_well_formed_machine_counts() {
    let mut s = registered_on_this();
    let data = json!({"hw_identity":hex::encode(snp_hash(THIS)),"nitro_epoch":6});
    event(&mut s, VERIFIER, "tee.machine", data);
    assert!(!asks(&mut s));
    for data in [
        json!({"hw_identity":hex::encode([1; 31]),"nitro_epoch":6}),
        json!({"hw_identity":hex::encode(snp_hash(THIS))}),
        json!({"nitro_epoch":6}),
    ] {
        let refused = s.observe(Event {
            chain_order: String::new(),
            id: serde_json::to_vec(&data).unwrap(),
            source: SELLER_WALLET,
            name: "tee.machine".into(),
            data,
            block_time: NOW,
        });
        assert!(refused.is_err());
    }
    assert!(!asks(&mut s));
}

/// P3, P4: a restarted seller program reads its machine and registration from
/// the chain again and makes the same decision.
#[test]
fn p4_the_replay_after_a_restart_gives_the_same_decision() {
    for (epoch, again) in [(5, false), (6, true)] {
        let mut s = ready();
        verified(&mut s, THIS);
        machine(&mut s, snp_hash(THIS), 5);
        registered(&mut s);
        machine(&mut s, snp_hash(THIS), epoch);
        assert_eq!(asks(&mut s), again, "epoch {epoch}");
    }
}

/// P4: `verify` carries the report, the cache key and the owner binding.
#[test]
fn p4_verify_carries_no_certificate() {
    let mut s = ready();
    {
        let mut program = s.0.program();
        program.challenge_at = Some(NOW);
        program.challenge_nonce = Some([0x51; 32]);
        program.challenge_expires_at = Some(NOW + 600);
    }
    s.0.attested(json!({"evidence":"LOCAL DUMMY"})).unwrap();
    let verify = wallets(&mut s)
        .into_iter()
        .find(|call| call.method == "verify")
        .expect("verify through the wallet");
    let mut fields: Vec<_> = verify.body.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["binding", "cache_key", "evidence"]);
}

/// P2, V5: with the raw collateral in `config` instead of a cache key,
/// `verify` carries that collateral.
#[test]
fn p2_verify_carries_the_raw_collateral_of_config() {
    let mut s = ready();
    let collateral = snp_collateral();
    let mut raw = config();
    raw.as_object_mut().unwrap().remove("cache_key");
    raw["collateral"] = collateral.clone();
    s.0.configure(&serde_json::to_vec(&raw).unwrap()).unwrap();
    {
        let mut program = s.0.program();
        program.challenge_at = Some(NOW);
        program.challenge_nonce = Some([0x51; 32]);
        program.challenge_expires_at = Some(NOW + 600);
    }
    s.0.attested(json!({"evidence":"LOCAL DUMMY"})).unwrap();
    let verify = wallets(&mut s)
        .into_iter()
        .find(|call| call.method == "verify")
        .expect("verify through the wallet");
    let mut fields: Vec<_> = verify.body.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["binding", "collateral", "evidence"]);
    assert_eq!(verify.body["collateral"], collateral);
}

/// P2: a typed V10 SNP collateral for `config`.
fn snp_collateral() -> Value {
    json!({"kind":"snp","data":{"ark_der":"AA==","intermediate_der":"AA==","vek_der":"AA==","crls_der":[]}})
}

/// P2, V5: the raw collateral next to a cache key is only the opening of
/// the local handoff; `verify` selects the cache key.
#[test]
fn p2_verify_selects_the_cache_key_next_to_raw_collateral() {
    let mut s = ready();
    let mut both = config();
    both["collateral"] = snp_collateral();
    s.0.configure(&serde_json::to_vec(&both).unwrap()).unwrap();
    {
        let mut program = s.0.program();
        program.challenge_at = Some(NOW);
        program.challenge_nonce = Some([0x51; 32]);
        program.challenge_expires_at = Some(NOW + 600);
    }
    s.0.attested(json!({"evidence":"LOCAL DUMMY"})).unwrap();
    let verify = wallets(&mut s)
        .into_iter()
        .find(|call| call.method == "verify")
        .expect("verify through the wallet");
    let mut fields: Vec<_> = verify.body.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["binding", "cache_key", "evidence"]);
    assert_eq!(verify.body["cache_key"], both["cache_key"]);
}

/// P4, V8: on TDX the hardware is the SHA-256 of the PPID.
#[test]
fn p4_a_tdx_machine_is_the_hash_of_its_ppid() {
    let ppid = [0x11; 16];
    let hw = format!(
        r#"{{"kind":"tdx","ppid":"{}","fmspc":"{}"}}"#,
        hex::encode(ppid),
        hex::encode([0x22; 6])
    );
    let mut s = ready();
    observe_verified(&mut s, VERIFIER, miner_key(), json!(hw)).unwrap();
    assert_eq!(s.0.program().hardware, Some(Sha256::digest(ppid).into()));
}

/// P4, V5: a `tee.verified` with this miner's key whose `hw_identity` is
/// missing or not the core's `HardwareIdentity` is malformed; an empty one
/// (Nitro) names no hardware.
#[test]
fn p4_a_malformed_hw_identity_is_refused() {
    let mut s = ready();
    let chip = hex::encode([0xaa; 64]);
    for hw in [
        Value::Null,
        json!(7),
        json!("A"),
        json!(format!(r#"{{"kind":"snp","chip_id":"{chip}"}}"#)),
        json!(format!(
            r#"{{"kind":"snp","chip_id":"{chip}","key_type":"vcek","x":1}}"#
        )),
        json!(format!(
            r#"{{"kind":"snp","chip_id":"{}","key_type":"vcek"}}"#,
            chip.to_uppercase()
        )),
        json!(r#"{"kind":"snp","chip_id":"aa","key_type":"vcek"}"#),
        json!(format!(
            r#"{{"kind":"snp","chip_id":"{chip}","key_type":"x"}}"#
        )),
        json!(format!(
            r#"{{"kind":"tdx","ppid":"{}","fmspc":"zz"}}"#,
            hex::encode([0x11; 16])
        )),
        json!(r#"{"kind":"nitro"}"#),
    ] {
        assert!(observe_verified(&mut s, VERIFIER, miner_key(), hw).is_err());
    }
    observe_verified(&mut s, VERIFIER, miner_key(), json!("")).unwrap();
    assert_eq!(s.0.program().hardware, None);
}

/// P4, V8, T §22: `machine_hash` of the core's `HardwareIdentity` forms (SNP
/// VCEK, SNP VLEK, TDX) is their `hardware_identity_hash`, the fixture that
/// tee-deploy checks against the core.
#[test]
fn p4_the_machine_hash_is_the_core_hash() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../tee-deploy/tests/fixtures/hardware_identity_hashes.json"
    ))
    .unwrap();
    let forms = fixture["forms"].as_array().unwrap();
    assert_eq!(forms.len(), 3);
    for form in forms {
        let hash = decode_hex::<32>(form["hash"].as_str().unwrap()).unwrap();
        assert_eq!(
            machine_hash(form["hw_identity"].as_str().unwrap()).unwrap(),
            Some(hash)
        );
    }
}

/// The miner key of the deals of `OLD_KEY_DEAL`, lost with its machine.
const OLD_KEY: [u8; 32] = [0x71; 32];
const OLD_KEY_DEAL: [u8; 64] = stream_address(BOOK, 0x72);
/// P16, P17: the `close` calls among `actions`, with their reasons (S5).
fn closes(actions: &[Action]) -> Vec<([u8; 64], Value)> {
    let close = |a: &Action| match a {
        Action::Wallet(c) if c.method == "close" => Some((c.to, c.body.clone())),
        _ => None,
    };
    actions.iter().filter_map(close).collect()
}
/// P15: the deals that get their last bill among `actions`.
fn last_bills(actions: &[Action]) -> Vec<[u8; 64]> {
    let bill = |a: &Action| match a {
        Action::Bill { stream, last: true } => Some(*stream),
        _ => None,
    };
    actions.iter().filter_map(bill).collect()
}
fn offers(actions: &[Action]) -> bool {
    actions.iter().any(|a| {
        matches!(a, Action::SignOffer { .. })
            || matches!(a, Action::Wallet(c) if c.method == "sell")
    })
}
/// The `withdraw` calls among `actions`, each executed by the seller wallet
/// (W1).
fn withdraws(s: &Seller, actions: &[Action]) -> Vec<[u8; 64]> {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let mut to = Vec::new();
    for action in actions {
        if let Action::Wallet(call) = action {
            if call.method == "withdraw" {
                let nonce = NOW * 1000 + NONCE.fetch_add(1, SeqCst);
                s.0.flight_sent(call, nonce);
                s.0.observe(Event {
                    chain_order: String::new(),
                    id: [b"withdraws".as_slice(), &nonce.to_be_bytes()].concat(),
                    source: SELLER_WALLET,
                    name: "tee.wallet.sent".into(),
                    data: json!({"nonce":nonce}),
                    block_time: NOW,
                })
                .unwrap();
                // The policy tests' stored offer was signed at NOW.
                s.0.observe(Event {
                    chain_order: String::new(),
                    id: [b"deleted".as_slice(), &nonce.to_be_bytes()].concat(),
                    source: call.to,
                    name: "tee.offer.deleted".into(),
                    data: json!({"seller_wallet":hex::encode(SELLER_WALLET),
                        "provider":hex::encode(provider_digest(PROVIDER)),"signed_at":NOW}),
                    block_time: NOW,
                })
                .unwrap();
                to.push(call.to);
            }
        }
    }
    to
}
fn request(deal: [u8; 64], n: u64) -> BuyerRequest {
    BuyerRequest {
        deal: hex::encode(deal),
        n: n.to_string(),
        sig: signature(deal),
        body: br#"{"model":"canonical","messages":[],"stream":true}"#.to_vec(),
    }
}
fn refused(s: &Seller, deal: [u8; 64], n: u64, at_s: u64) -> (u16, &'static str) {
    let error = s.0.admit(request(deal, n), NOW + at_s, 0).unwrap_err();
    (error.status, error.code)
}
/// `ready` with its offer stored, whose miner keys were registered at `NOW`,
/// and a critical change effective at `NOW + 3`.
fn before_a_critical_change() -> Seller {
    let mut s = ready();
    event(
        &mut s,
        BOOK,
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),"miner_pubkey":hex::encode(miner_key()),"signed_at":NOW}),
    );
    select(&mut s, NOW + 3, true);
    s
}
fn ended(s: &mut Seller, deal: [u8; 64]) {
    event(
        s,
        BOOK,
        "tee.stream.ended",
        json!({"stream":hex::encode(deal),"seller_wallet":hex::encode(SELLER_WALLET),"handover":true}),
    );
}

/// P17, P15: once the `effective_at` of a critical change has passed, the
/// seller program sends no offer, ends each open deal of its key with the last
/// bill, admits nothing more, still sends the
/// certificate of a request it admitted before, and sends the miner the new
/// `critical_at` only after each deal's `tee.stream.ended`; until then it
/// sends the previous one.
#[test]
fn p17_a_critical_change_ends_the_deals_before_the_miner_gets_it() {
    const SECOND: [u8; 64] = stream_address(BOOK, 0x73);
    let mut s = before_a_critical_change();
    event(&mut s, BOOK, "tee.stream.deployed", deployed(SECOND));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(SECOND)),
    );
    event(&mut s, SECOND, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(SECOND, Some(keep() + 1000));
    event(&mut s, SECOND, "tee.stream.handover", handover());
    let admission = s.0.admit(request(STREAM, 1), NOW, 0).unwrap();
    read_at(&mut s, 2);
    let actions = s.tick();
    assert_eq!(closes(&actions), []);
    assert_eq!(withdraws(&s, &actions), Vec::<[u8; 64]>::new());
    assert_eq!(admitted(actions)[0]["critical_at"], 0);

    read_at(&mut s, 3);
    let actions = s.tick();
    // P12: the deal without an answer ends now. The running request holds the other one.
    assert_eq!(closes(&actions), []);
    assert_eq!(last_bills(&actions), [SECOND]);
    for action in &actions {
        if let Action::Wallet(call) = action {
            assert!(s.0.call_allowed(call, NOW + 3, 0), "{call:?}");
        }
    }
    assert_eq!(withdraws(&s, &actions), [BOOK]);
    assert!(!offers(&actions));
    // T §10.13: the transfer mark is effective at once; the destruction mark
    // stays deferred until the deals have ended (P17).
    assert_eq!(
        admitted(actions),
        [
            json!({"releases":[],"critical_at":0,"transfer_critical_at":NOW + 3,
            "chain_time":NOW + 3,"valid_until":null,"policy_selection":hex::encode([1u8; 32])})
        ]
    );
    assert_eq!(refused(&s, STREAM, 2, 3), (410, "closed"));
    assert_eq!(refused(&s, SECOND, 1, 3), (410, "closed"));

    let calls =
        s.0.finish(&admission, Some(certificate(STREAM, 1, 1)), true, None)
            .unwrap();
    assert_eq!(calls[0].method, "invoice");
    assert!(s.0.call_allowed(&calls[0], NOW + 3, 0));
    assert_eq!(s.0.due_invoices((NOW + 3) * 1000, false).len(), 1);
    event(&mut s, BOOK, "tee.request.closed", closed(STREAM, 1, 1, 16));
    let actions = s.tick();
    assert_eq!(closes(&actions), []);
    assert_eq!(last_bills(&actions), [STREAM]);

    // A new release sends the previous `critical_at` while the deals are open.
    event(&mut s, RELEASES, "tee.release.admitted", release());
    read_at(&mut s, 4);
    let actions = s.tick();
    assert_eq!(closes(&actions), []);
    assert!(!offers(&actions));
    assert_eq!(admitted(actions)[0]["critical_at"], 0);
    assert!(!s.0.call_allowed(&calls[0], NOW + 4, 0));

    // S5, P15: neither last bill was accepted, and the seller is silent for more than 1,200 s.
    read_at(&mut s, 1200);
    assert_eq!(closes(&s.tick()), []);
    read_at(&mut s, 1204);
    let actions = s.tick();
    let closed = closes(&actions);
    assert_eq!(closed.len(), 2);
    for stream in [STREAM, SECOND] {
        assert!(closed.contains(&(stream, json!({}))));
    }
    // T §10.13: the earlier view's `valid_until` has passed; the same marks.
    let bodies = admitted(actions);
    assert!(bodies.iter().all(|body| body["critical_at"] == 0));
    ended(&mut s, STREAM);
    let actions = s.tick();
    assert_eq!(closes(&actions), []);
    assert_eq!(admitted(actions), Vec::<Value>::new(), "a deal is open");
    ended(&mut s, SECOND);
    let actions = s.tick();
    assert!(!offers(&actions), "the miner has not accepted the body yet");
    assert_eq!(admitted(actions)[0]["critical_at"], NOW + 3);
}

/// B5, P17, P15: a deploy that failed never emits its first
/// `tee.stream.funded`, so its deal never exists: beside an open deal, the
/// critical change reaches the miner once the open deals ended, and no call
/// goes to the failed stream's address, also after its idle time. A deal
/// whose first funding comes later is waited for from then on; without a handover
/// no bill can end it, so it ends after the seller's silence.
#[test]
fn p17_a_failed_deploy_beside_an_open_deal_holds_nothing_and_gets_no_call() {
    const FAILED: [u8; 64] = stream_address(BOOK, 0x78);
    const LATE: [u8; 64] = stream_address(BOOK, 0x79);
    let to_failed = |actions: &[Action]| {
        actions.iter().any(|action| match action {
            Action::Wallet(call) => call.to == FAILED,
            Action::Handover { stream, .. } => *stream == FAILED,
            _ => false,
        })
    };
    let mut s = before_a_critical_change();
    event(&mut s, BOOK, "tee.stream.deployed", deployed(FAILED));
    event(
        &mut s,
        BOOK,
        "tee.stream.rates",
        rates(&deal_fields(FAILED)),
    );
    event(&mut s, BOOK, "tee.stream.deployed", deployed(LATE));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(LATE)));
    read_at(&mut s, 3);
    let actions = s.tick();
    assert!(!to_failed(&actions));
    assert_eq!(closes(&actions), []);
    assert_eq!(last_bills(&actions), [STREAM]);
    assert_eq!(withdraws(&s, &actions), [BOOK]);
    event(&mut s, LATE, "tee.stream.funded", json!({"amount":1000}));
    s.stream_balance(LATE, Some(keep() + 1000));
    let actions = s.tick();
    assert_eq!((closes(&actions), last_bills(&actions)), (vec![], vec![]));
    ended(&mut s, STREAM);
    let actions = s.tick();
    assert_eq!(admitted(actions), Vec::<Value>::new(), "a deal is open");
    read_at(&mut s, 1201);
    assert_eq!(closes(&s.tick()), [(LATE, json!({}))]);
    ended(&mut s, LATE);
    read_at(&mut s, 3601);
    let actions = s.tick();
    assert!(!to_failed(&actions));
    assert_eq!(admitted(actions)[0]["critical_at"], NOW + 3);
}

/// P17: a critical change for an open deal reaches the miner only after its `tee.stream.ended`.
#[test]
fn p17_a_deal_in_the_view_holds_the_critical_change() {
    const READ: [u8; 64] = stream_address(BOOK, 0x7a);
    let read = Event {
        chain_order: String::new(),
        id: b"handover".to_vec(),
        source: READ,
        name: "tee.stream.handover".into(),
        data: handover(),
        block_time: NOW,
    };
    let mut s = before_a_critical_change();
    event(&mut s, BOOK, "tee.stream.deployed", deployed(READ));
    event(&mut s, BOOK, "tee.stream.rates", rates(&deal_fields(READ)));
    s.apply_read(NOW * 1000, NOW * 1000, vec![read]).unwrap();
    ended(&mut s, STREAM);
    read_at(&mut s, 3);
    let actions = s.tick();
    assert_eq!(withdraws(&s, &actions), [BOOK]);
    assert_eq!(admitted(s.tick()), Vec::<Value>::new(), "a deal is open");
    ended(&mut s, READ);
    assert_eq!(admitted(s.tick())[0]["critical_at"], NOW + 3);
}

/// P17: while the miner has not accepted the new `critical_at`, as when
/// `PUT /v1/tool/admitted` fails, it still has the old keys: no offer goes
/// out until it accepted it.
#[test]
fn p17_no_offer_goes_out_before_the_miner_accepted_the_critical_at() {
    let mut s = before_a_critical_change();
    s.tick();
    ended(&mut s, STREAM);
    read_at(&mut s, 3);
    let first = s.tick();
    assert_eq!(withdraws(&s, &first), [BOOK]);
    for _ in 0..2 {
        let actions = s.tick();
        assert!(!offers(&actions));
        assert_eq!(admitted(actions)[0]["critical_at"], NOW + 3);
        s.0.admitted_failed();
    }
    let actions = s.tick();
    assert!(!offers(&actions));
    s.0.admitted_accepted(&admitted(actions)[0]);
    assert!(offers(&s.tick()));
}

/// P17: a `sell` that was signed before the change does not go out; a new
/// offer does once the miner accepted the body.
#[test]
fn p17_a_queued_sell_does_not_go_out_after_the_change() {
    let mut s = ready();
    let mut moved = config();
    moved["models"][MODEL][PROVIDER]["prices"] = json!([2_000_000, 250_000, 2_000_000]);
    s.configure(&serde_json::to_vec(&moved).unwrap()).unwrap();
    assert!(offers(&s.tick()));
    s.signed_offer(
        MODEL,
        json!({"signed_at":NOW + 1,"offer_sig":hex::encode([0x61;64])}),
    )
    .unwrap();
    let sell = wallets(&mut s)
        .into_iter()
        .find(|call| call.method == "sell")
        .unwrap();
    assert!(s.0.call_allowed(&sell, NOW, 0));
    select(&mut s, NOW - 5, true);
    let actions = s.tick();
    assert!(!s.0.call_allowed(&sell, NOW, 0));
    withdraws(&s, &actions);
    ended(&mut s, STREAM);
    let body = admitted(s.tick()).remove(0);
    assert!(!s.0.call_allowed(&sell, NOW, 0));
    s.0.admitted_accepted(&body);
    assert!(offers(&s.tick()));
    assert!(!s.0.call_allowed(&sell, NOW, 0));
}

/// P3, P17: an offer of another miner key of the seller wallet, from before
/// the start, is withdrawn once `config` and the miner's status are read, and
/// this miner's offer goes out after that.
#[test]
fn p3_an_offer_of_another_key_of_the_wallet_is_withdrawn() {
    let mut s = ready();
    *lock(&s.0.book_offers(MODEL).unwrap())
        .get_mut(PROVIDER)
        .unwrap() = OfferState::default();
    event(
        &mut s,
        BOOK,
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),
            "miner_pubkey":hex::encode(OLD_KEY),"signed_at":NOW}),
    );
    let actions = s.tick();
    assert_eq!(withdraws(&s, &actions), [BOOK]);
    assert!(!offers(&actions));
    let actions = s.tick();
    assert_eq!(withdraws(&s, &actions), Vec::<[u8; 64]>::new());
}

/// P17, P8: a deal of an old key that appears after the miner accepted the
/// change gets no call before the seller's silence: this miner's deal and offer stay, and
/// the `critical_at` that the miner accepted is not lowered. While the miner has
/// not accepted the change, this miner's deal and offer end too, whatever its
/// registration says.
#[test]
fn p17_a_deal_of_an_old_key_ends_no_deal_or_offer_of_the_accepted_change() {
    for (accepted, ends) in [(NOW - 5, false), (NOW - 60, true)] {
        let mut s = ready();
        event(
            &mut s,
            BOOK,
            "tee.offer.stored",
            json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),
                "miner_pubkey":hex::encode(miner_key()),"signed_at":NOW}),
        );
        for effective_at in [NOW - 60, NOW - 5] {
            select(&mut s, effective_at, true);
        }
        s.0.admitted_delivered(json!({"releases":[],"critical_at":accepted}));
        let mut old_key = registration(NOW - 70, NOW + 86400);
        old_key["miner_pubkey"] = json!(hex::encode(OLD_KEY));
        event(&mut s, SELLER_WALLET, "tee.registration_v2", old_key);
        event(
            &mut s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, NOW + 86400),
        );
        let mut fields = deal_fields(OLD_KEY_DEAL);
        fields["miner_pubkey"] = json!(hex::encode(OLD_KEY));
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
        event(
            &mut s,
            OLD_KEY_DEAL,
            "tee.stream.funded",
            json!({"amount":1000}),
        );
        let actions = s.tick();
        let (billed, withdrawn) = if ends {
            (vec![STREAM], vec![BOOK])
        } else {
            (vec![], vec![])
        };
        assert_eq!(closes(&actions), [], "{accepted}");
        assert_eq!(last_bills(&actions), billed, "{accepted}");
        assert_eq!(withdraws(&s, &actions), withdrawn, "{accepted}");
        let lowered = admitted(actions);
        assert!(lowered.iter().all(|b| b["critical_at"] == accepted));
        assert_eq!(s.0.admit(request(STREAM, 1), NOW, 0).is_err(), ends);
    }
}

/// P17, P3: after lost keys the miner made its keys under the previous
/// `critical_at`, because a deal of the old keys is open: although the seller
/// program registers them after the change, the greater `critical_at` replaces
/// them, so no offer goes out until the miner accepted it.
#[test]
fn p17_keys_made_under_the_previous_critical_at_get_no_offer() {
    // P1: a key without a known registration predates every change.
    for old_registration in [Some(NOW - 50), None] {
        let mut s = ready();
        *lock(&s.0.book_offers(MODEL).unwrap())
            .get_mut(PROVIDER)
            .unwrap() = OfferState {
            funds: Some(0),
            withdrawn_at_start: true,
            ..OfferState::default()
        };
        ended(&mut s, STREAM);
        for effective_at in [NOW - 60, NOW - 5] {
            select(&mut s, effective_at, true);
        }
        if let Some(issued_at) = old_registration {
            let mut old_key = registration(issued_at, NOW + 86400);
            old_key["miner_pubkey"] = json!(hex::encode(OLD_KEY));
            event(&mut s, SELLER_WALLET, "tee.registration_v2", old_key);
        }
        let mut fields = deal_fields(OLD_KEY_DEAL);
        fields["miner_pubkey"] = json!(hex::encode(OLD_KEY));
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
        event(
            &mut s,
            OLD_KEY_DEAL,
            "tee.stream.funded",
            json!({"amount":1000}),
        );
        s.0.admitted_delivered(json!({"releases":[],"critical_at":NOW - 60}));
        event(
            &mut s,
            SELLER_WALLET,
            "tee.registration_v2",
            registration(NOW, NOW + 86400),
        );
        let actions = s.tick();
        assert!(!offers(&actions), "the keys predate the change");
        assert_eq!(closes(&actions), []);
        assert!(admitted(actions)
            .iter()
            .all(|b| b["critical_at"] == NOW - 60));
        assert!(!offers(&s.tick()));
        ended(&mut s, OLD_KEY_DEAL);
        let actions = s.tick();
        assert!(!offers(&actions));
        let body = admitted(actions).remove(0);
        assert_eq!(body["critical_at"], NOW - 5);
        assert!(!offers(&s.tick()));
        s.0.admitted_accepted(&body);
        assert!(offers(&s.tick()));
    }
}

/// P17: an offer of another key that does not predate the change holds nothing,
/// also while its `withdraw` is not accepted.
#[test]
fn p17_an_offer_of_a_key_younger_than_the_change_holds_nothing() {
    let mut s = ready();
    *lock(&s.0.book_offers(MODEL).unwrap())
        .get_mut(PROVIDER)
        .unwrap() = OfferState::default();
    ended(&mut s, STREAM);
    for effective_at in [NOW - 60, NOW - 5] {
        select(&mut s, effective_at, true);
    }
    s.0.admitted_delivered(json!({"releases":[],"critical_at":NOW - 60}));
    let mut young = registration(NOW, NOW + 86400);
    young["miner_pubkey"] = json!(hex::encode(OLD_KEY));
    event(&mut s, SELLER_WALLET, "tee.registration_v2", young);
    // R2: the predecessor first registered after the change. This key is current again.
    registered(&mut s);
    event(
        &mut s,
        BOOK,
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),
            "miner_pubkey":hex::encode(OLD_KEY),"signed_at":NOW}),
    );
    let actions = s.tick();
    assert!(actions.iter().any(|action| matches!(action,
        Action::Wallet(call) if call.method == "withdraw")));
    assert_eq!(admitted(actions)[0]["critical_at"], NOW - 5);
    assert_eq!(admitted(s.tick()), Vec::<Value>::new());
}

/// P17: without a deal too, the `withdraw` of the offer goes out before the
/// new `critical_at`.
#[test]
fn p17_a_critical_change_waits_for_the_withdraw() {
    let mut s = before_a_critical_change();
    s.tick();
    ended(&mut s, STREAM);
    read_at(&mut s, 3);
    let first = s.tick();
    // T §10.13: only the transfer mark moves before the withdraw.
    assert_eq!(
        admitted(first.clone()),
        [
            json!({"releases":[],"critical_at":0,"transfer_critical_at":NOW + 3,
            "chain_time":NOW + 3,"valid_until":null,"policy_selection":hex::encode([1u8; 32])})
        ]
    );
    assert_eq!(admitted(s.tick()), Vec::<Value>::new(), "not accepted yet");
    assert_eq!(withdraws(&s, &first), [BOOK]);
    assert_eq!(admitted(s.tick())[0]["critical_at"], NOW + 3);
}

/// P17: a restarted seller program reads from the chain that a critical
/// change passed while the deals of its keys were open: it ends them and
/// its first body has the previous `critical_at`.
#[test]
fn p17_a_restart_before_the_deals_ended_sends_the_previous_critical_at() {
    for (registered, previous, billed) in [
        // The keys predate the change at `NOW - 5` only.
        (NOW - 50, NOW - 60, vec![STREAM]),
        // They predate both changes.
        (NOW - 70, 0, vec![STREAM]),
        // They predate none.
        (NOW - 5, NOW - 5, vec![]),
    ] {
        // P1: the view of the start has zero keys.
        let (mut view, mut s) = (test_seller(), test_seller());
        view.0.identities.miner = [0; 32];
        for s in [&mut view, &mut s] {
            // P7: the view follows the book of a model that `config` selects.
            s.configure(&serde_json::to_vec(&config()).unwrap())
                .unwrap();
            read_at(s, 0);
            for effective_at in [NOW - 60, NOW - 5] {
                select(s, effective_at, true);
            }
            // A renewal is not the first registration of the keys.
            for issued_at in [registered, NOW - 1] {
                event(
                    s,
                    SELLER_WALLET,
                    "tee.registration_v2",
                    registration(issued_at, NOW + 86400),
                );
            }
            event(s, BOOK, "tee.stream.deployed", deployed(STREAM));
            event(s, BOOK, "tee.stream.rates", rates(&deal_fields(STREAM)));
            event(s, STREAM, "tee.stream.funded", json!({"amount":1000}));
            s.stream_balance(STREAM, Some(keep() + 1000));
            event(s, STREAM, "tee.stream.handover", handover());
        }
        let first = admitted(view.tick()).remove(0);
        assert_eq!(first["critical_at"], previous);
        s.0.admitted_delivered(first);
        let actions = s.tick();
        assert_eq!(closes(&actions), [], "{registered}");
        assert_eq!(last_bills(&actions), billed, "{registered}");
        ended(&mut s, STREAM);
        let body = admitted(s.tick());
        assert_eq!(body.is_empty(), previous == NOW - 5, "{registered}");
        assert!(body.iter().all(|b| b["critical_at"] == NOW - 5));
    }
}

/// P3, S5: with other keys than before, the seller program serves, hands over and bills no open deal
/// of its wallet whose `miner_pubkey` is not its `sign`. It is silent there, and once the silence
/// has passed the ordinary `close` ends each one. Its own deals go on.
#[test]
fn p3_the_deals_of_another_key_end_after_the_silence_of_the_seller() {
    const OTHER_WALLET_DEAL: [u8; 64] = stream_address(BOOK, 0x74);
    const ENDED: [u8; 64] = stream_address(BOOK, 0x75);
    let mut s = test_seller();
    // P7: the view follows the book of a model that `config` selects.
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    read_at(&mut s, 0);
    registered(&mut s);
    for (stream, wallet) in [
        (OLD_KEY_DEAL, SELLER_WALLET),
        (ENDED, SELLER_WALLET),
        (OTHER_WALLET_DEAL, [0x76; 64]),
    ] {
        let mut fields = deal_fields(stream);
        fields["seller_wallet"] = json!(hex::encode(wallet));
        fields["miner_pubkey"] = json!(hex::encode(OLD_KEY));
        fields["tls_spki_sha256"] = json!(hex::encode([0x77; 32]));
        event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
        event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
        event(&mut s, stream, "tee.stream.funded", json!({"amount":1000}));
        s.stream_balance(stream, Some(keep() + 1000));
        event(&mut s, stream, "tee.stream.handover", handover());
    }
    ended(&mut s, ENDED);
    let actions = s.tick();
    let touches = |a: &Action| matches!(a, Action::Handover { .. } | Action::Bill { .. });
    assert!(!actions.iter().any(touches));
    assert_eq!(closes(&actions), []);
    read_at(&mut s, 1200);
    assert_eq!(closes(&s.tick()), []);
    read_at(&mut s, 1201);
    assert_eq!(closes(&s.tick()), [(OLD_KEY_DEAL, json!({}))], "P15");
    let mut s = ready();
    let mut fields = deal_fields(OLD_KEY_DEAL);
    fields["miner_pubkey"] = json!(hex::encode(OLD_KEY));
    event(&mut s, BOOK, "tee.stream.deployed", pack(&fields));
    event(&mut s, BOOK, "tee.stream.rates", rates(&fields));
    event(&mut s, OLD_KEY_DEAL, "tee.stream.handover", handover());
    event(
        &mut s,
        OLD_KEY_DEAL,
        "tee.stream.funded",
        json!({"amount":1000}),
    );
    assert_eq!(refused(&s, OLD_KEY_DEAL, 1, 0), (401, "unknown_deal"));
    // P2, P16: the new address goes to the deal of the current keys only.
    let mut moved = config();
    moved["address"] = json!("moved.invalid:8701");
    s.configure(&serde_json::to_vec(&moved).unwrap()).unwrap();
    let actions = s.tick();
    let handed_over: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            Action::Handover { stream, .. } => Some(*stream),
            _ => None,
        })
        .collect();
    assert_eq!(handed_over, [STREAM]);
    assert_eq!(closes(&actions), []);
    assert_eq!(withdraws(&s, &actions), Vec::<[u8; 64]>::new());
    // P16 changes the endpoint without an execution handoff.
    assert!(s.0.admit(request(STREAM, 1), NOW, 0).is_ok());
    event(&mut s, STREAM, "tee.stream.handover", handover());
    assert!(s.0.admit(request(STREAM, 2), NOW, 0).is_ok());
}

/// P3: the `tee.release.retiring` event of the release of a TDX miner, from
/// the contract with the deployer and miner code, ends its deals and offers;
/// another release, source or platform ends nothing.
#[test]
fn p3_a_tdx_miner_ends_its_deals_when_its_release_is_set_to_retire() {
    let own = [9u8; 32];
    for (platform, source, release, first, ends) in [
        ("tdx", RELEASES, own, false, true),
        ("tdx", RELEASES, own, true, true),
        ("tdx", RELEASES, [8; 32], false, false),
        ("tdx", VERIFIER, own, false, false),
        ("snp", RELEASES, own, false, false),
    ] {
        let mut s = ready();
        s.0.identities.platform = platform.into();
        event(
            &mut s,
            BOOK,
            "tee.offer.stored",
            json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),"miner_pubkey":hex::encode(miner_key()),"signed_at":NOW}),
        );
        event(
            &mut s,
            source,
            "tee.release.retiring",
            json!({"release_id":hex::encode(release),"retire_at":NOW + 86400}),
        );
        if first {
            // The registration is read after the event, as at a restart.
            event(
                &mut s,
                SELLER_WALLET,
                "tee.registration_v2",
                registration(NOW, NOW + 86400),
            );
        }
        let actions = s.tick();
        let case = (platform, release, ends);
        let (deals, books) = if ends {
            (vec![STREAM], vec![BOOK])
        } else {
            (vec![], vec![])
        };
        assert_eq!(closes(&actions), [], "{case:?}");
        assert_eq!(last_bills(&actions), deals, "{case:?}");
        assert_eq!(withdraws(&s, &actions), books, "{case:?}");
        assert!(!offers(&s.tick()), "{case:?}");
        assert_eq!(s.0.admit(request(STREAM, 1), NOW, 0).is_ok(), !ends);
        let error = s
            .observe(Event {
                chain_order: String::new(),
                id: b"malformed".to_vec(),
                source: RELEASES,
                name: "tee.release.retiring".into(),
                data: json!({"retire_at":NOW}),
                block_time: NOW,
            })
            .unwrap_err();
        assert_eq!(error.code, "malformed");
    }
}

/// P2, S9, §3.1: the last address whose handover event fits the AVM limit of
/// 500 bytes (201 bytes and the ciphertext, 16 bytes longer) is accepted; one
/// byte more is refused.
#[test]
fn p2_the_address_bound_follows_the_handover_event_limit() {
    let mut s = ready();
    let mut longest = config();
    longest["address"] = json!(format!("{}:8701", "a".repeat(278)));
    s.configure(&serde_json::to_vec(&longest).unwrap()).unwrap();
    let mut longer = config();
    longer["address"] = json!(format!("{}:8701", "a".repeat(279)));
    assert!(s.configure(&serde_json::to_vec(&longer).unwrap()).is_err());
}

/// M K3: the joined `tee.release.body` of the admission of the release `id`.
fn admission_body(id: [u8; 32], measurements: &[u8]) -> String {
    let measurements = std::str::from_utf8(measurements).unwrap();
    let id = hex::encode(id);
    hex::encode(format!(
        r#"{{"csp_ids":[],"measurements":{measurements},"module":false,"release_id":"{id}"}}"#
    ))
}

fn local_openings(actions: Vec<Action>) -> Vec<Value> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::LocalOpening { body } => Some(body),
            _ => None,
        })
        .collect()
}

/// T §6.2, §10.13, M K3, P2: the seller installs the local public appraisal
/// opening of the miner's registered release with each release view: the
/// exact `measurements` of the parts of its `tee.release.admitted`, whose
/// SHA-256 is the event's digest, and the raw collateral of the applied
/// `config`. A digest mismatch, the body of another release, an event without
/// its parts or a config without raw collateral installs nothing.
#[test]
fn t10_13_the_seller_installs_the_local_opening_from_the_admitted_release() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let own = [9u8; 32];
    let measurements = br#"{"os_images":[],"uki":[]}"#;
    let admitted_event = |id: [u8; 32], digest: [u8; 32], body: Option<String>| {
        let mut data = json!({"release_id":hex::encode(id),"platform":"tdx",
            "measurements_sha256":hex::encode(digest)});
        if let Some(body) = body {
            data["body"] = json!(body);
        }
        data
    };
    let digest: [u8; 32] = Sha256::digest(measurements).into();
    let with_collateral = |s: &mut Seller| {
        let mut both = config();
        both["collateral"] = snp_collateral();
        s.0.configure(&serde_json::to_vec(&both).unwrap()).unwrap();
    };
    let cases: [(Value, bool); 4] = [
        // The digest of other bytes.
        (
            admitted_event(own, [0x81; 32], Some(admission_body(own, measurements))),
            false,
        ),
        // The body of another release.
        (
            admitted_event(own, digest, Some(admission_body([8; 32], measurements))),
            false,
        ),
        // No parts.
        (admitted_event(own, digest, None), false),
        (
            admitted_event(own, digest, Some(admission_body(own, measurements))),
            true,
        ),
    ];
    for (data, installs) in cases {
        let mut s = ready();
        with_collateral(&mut s);
        event(&mut s, RELEASES, "tee.release.admitted", data);
        let openings = local_openings(s.tick());
        if !installs {
            assert_eq!(openings, Vec::<Value>::new());
            continue;
        }
        let collateral = serde_json::to_vec(&snp_collateral()).unwrap();
        assert_eq!(
            openings,
            [json!({"local_release":hex::encode(own),
                "measurements":STANDARD.encode(measurements),"collateral":STANDARD.encode(collateral)})]
        );
        // The next release view sends it again.
        s.0.program().admitted_due = true;
        assert_eq!(local_openings(s.tick()).len(), 1);
    }
    // Without raw collateral in the applied config: nothing.
    let mut s = ready();
    let data = admitted_event(own, digest, Some(admission_body(own, measurements)));
    event(&mut s, RELEASES, "tee.release.admitted", data);
    assert_eq!(local_openings(s.tick()), Vec::<Value>::new());
}

/// K4: "no later selection advancing announced deadline": a later selection
/// with a later critical cutoff neither moves nor drops the deadline that the
/// first one announced.
#[test]
fn k4_a_later_selection_leaves_an_announced_deadline_in_place() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    let select = |s: &mut Seller, code: u8, opening: Vec<u8>| {
        let wasm = executable(&policy_record(&opening), false);
        assert!(s.verifier_executable(&wasm));
        let code_hash = hex::encode(blake3::hash(&wasm).as_bytes());
        let data = json!({"selected_code_id":hex::encode([code;32]),"code_hash":code_hash});
        event(s, VERIFIER, "tee.code.selected", data);
        admitted(s.tick()).pop().expect("a view")
    };
    assert_eq!(
        select(&mut s, 7, critical_opening())["valid_until"],
        NOW + 50
    );
    let later = String::from_utf8(critical_opening()).unwrap();
    let later = later.replace(&(NOW + 50).to_string(), &(NOW + 80).to_string());
    let body = select(&mut s, 8, later.into_bytes());
    assert_eq!(body["policy_selection"], hex::encode([8u8; 32]));
    assert_eq!(
        (&body["valid_until"], &body["critical_at"]),
        (&json!(NOW + 50), &json!(0))
    );
    for (at_s, critical, until) in [
        (49, 0, json!(NOW + 50)),
        (50, NOW + 50, json!(NOW + 80)),
        (79, NOW + 50, json!(NOW + 80)),
        (80, NOW + 80, Value::Null),
    ] {
        read_at(&mut s, at_s);
        let body = admitted(s.tick()).pop().expect("a view");
        assert_eq!(body["critical_at"], critical, "{at_s}");
        assert_eq!(body["valid_until"], until, "{at_s}");
    }
}

/// T §10.13: with a retirement and a critical change ahead `valid_until` is the smaller of the
/// two; one that passed no longer counts, and after both it is `null`.
#[test]
fn t10_13_valid_until_is_the_smaller_of_a_retirement_and_a_critical_change() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    event(&mut s, RELEASES, "tee.release.admitted", release());
    select(&mut s, NOW + 50, true);
    let mut valid_until = |retire_s: Option<u64>, at_s: u64| {
        if let Some(retire_s) = retire_s {
            let id = hex::encode([1u8; 32]);
            let retiring = json!({"release_id":id,"retire_at":NOW + retire_s});
            event(&mut s, RELEASES, "tee.release.retiring", retiring);
        }
        read_at(&mut s, at_s);
        let body = admitted(s.tick()).pop().unwrap();
        body["valid_until"].as_u64().map(|at| at - NOW)
    };
    assert_eq!(valid_until(Some(100), 0), Some(50));
    assert_eq!(valid_until(Some(30), 1), Some(30));
    assert_eq!(valid_until(None, 31), Some(50));
    assert_eq!(valid_until(None, 51), None);
}

/// P2: "The seller program does not fetch vendor collateral itself": a renewal asks for a challenge, for
/// a report and for nothing else, and `verify` carries the collateral of `config` as it stands there.
#[test]
fn p2_a_renewal_fetches_no_collateral_and_sends_that_of_config() {
    let mut s = ready();
    let mut raw = config();
    raw.as_object_mut().unwrap().remove("cache_key");
    raw["collateral"] = snp_collateral();
    s.0.configure(&serde_json::to_vec(&raw).unwrap()).unwrap();
    // Every action that the program knows is named here: one that fetches has no place.
    let step = |s: &mut Seller| {
        let (mut calls, mut reports) = (Vec::new(), 0);
        for action in s.tick() {
            match action {
                Action::Wallet(call) if call.to == VERIFIER => calls.push(call),
                Action::Attest { .. } => reports += 1,
                Action::Wallet(_)
                | Action::SignOffer { .. }
                | Action::Handover { .. }
                | Action::Admitted { .. }
                | Action::LocalOpening { .. }
                | Action::Book { .. }
                | Action::SaleCapacity { .. }
                | Action::Bill { .. }
                | Action::ProbeClaim { .. } => {}
            }
        }
        (calls, reports)
    };
    read_at(&mut s, 43_199);
    assert!(step(&mut s).0.is_empty());
    read_at(&mut s, 43_200);
    let (calls, reports) = step(&mut s);
    let methods: Vec<_> = calls.iter().map(|call| call.method.as_str()).collect();
    assert_eq!((methods, reports), (vec!["challenge"], 0));
    let challenge = json!({"caller":hex::encode(SELLER_WALLET),
        "nonce":hex::encode([0x51; 32]),"expires_at":NOW + 43_800});
    event(&mut s, VERIFIER, "tee.challenge", challenge);
    let (calls, reports) = step(&mut s);
    assert_eq!((calls.len(), reports), (0, 1));
    s.0.attested(json!({"evidence":"LOCAL DUMMY"})).unwrap();
    let (calls, reports) = step(&mut s);
    assert_eq!((calls.len(), reports), (1, 0));
    assert_eq!(calls[0].method, "verify");
    assert_eq!(calls[0].body["collateral"], raw["collateral"]);
}

fn another_machine(s: &mut Seller) {
    let mut other = registration(NOW, NOW + 86400);
    other["miner_pubkey"] = json!(hex::encode(OLD_KEY));
    event(s, SELLER_WALLET, "tee.registration_v2", other);
}

fn other_work(s: &mut Seller) {
    event(
        s,
        BOOK,
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(PROVIDER)),
            "miner_pubkey":hex::encode(OLD_KEY),"signed_at":NOW + 1}),
    );
    let mut fields = deal_fields(OLD_KEY_DEAL);
    fields["miner_pubkey"] = json!(hex::encode(OLD_KEY));
    event(s, BOOK, "tee.stream.deployed", pack(&fields));
    event(s, BOOK, "tee.stream.rates", rates(&fields));
    event(s, OLD_KEY_DEAL, "tee.stream.funded", json!({"amount":1000}));
    read_at(s, 1201);
}

#[test]
fn replacement_leaves_the_new_offer_alone() {
    let mut s = ready();
    another_machine(&mut s);
    other_work(&mut s);
    let actions = s.tick();
    assert!(withdraws(&s, &actions).is_empty());
    assert!(!offers(&actions));
}

#[test]
fn replacement_closes_only_its_own_silent_deal() {
    let mut s = ready();
    another_machine(&mut s);
    other_work(&mut s);
    assert_eq!(closes(&s.tick()), [(STREAM, json!({}))]);
    ended(&mut s, STREAM);
    assert!(closes(&s.tick()).is_empty());
}

#[test]
fn replacement_does_not_challenge_again_or_replay_an_older_registration() {
    let mut s = ready();
    another_machine(&mut s);
    assert!(!asks(&mut s));
    event(
        &mut s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW - 1, NOW + 86400),
    );
    assert!(s.0.registration_sha256().is_none());
    assert!(!asks(&mut s));
}

#[test]
fn replacement_waits_for_its_wallet_event_before_cleanup() {
    let mut s = test_seller();
    read_at(&mut s, 0);
    s.configure(&serde_json::to_vec(&config()).unwrap())
        .unwrap();
    s.update_status(status(256, 4, true)).unwrap();
    another_machine(&mut s);
    other_work(&mut s);
    let actions = s.tick();
    assert!(actions
        .iter()
        .any(|a| matches!(a, Action::Wallet(c) if c.method == "challenge")));
    assert!(withdraws(&s, &actions).is_empty());
    assert!(closes(&actions).is_empty());
    assert!(!offers(&actions));
    event(
        &mut s,
        SELLER_WALLET,
        "tee.registration_v2",
        registration(NOW + 1201, NOW + 86400),
    );
    let actions = s.tick();
    assert_eq!(withdraws(&s, &actions), [BOOK]);
    assert_eq!(closes(&actions), [(OLD_KEY_DEAL, json!({}))]);
}

#[test]
fn replacement_rechecks_queued_cleanup_before_send() {
    let mut s = ready();
    other_work(&mut s);
    let actions = s.tick();
    assert_eq!(
        closes(&actions),
        [(STREAM, json!({})), (OLD_KEY_DEAL, json!({}))]
    );
    another_machine(&mut s);
    for action in actions {
        if let Action::Wallet(call) = action {
            if matches!(call.method.as_str(), "withdraw" | "close") {
                assert_eq!(s.0.call_allowed(&call, NOW + 1201, 0), call.to == STREAM);
            }
        }
    }
}

#[test]
fn replacement_reports_another_machine() {
    let mut s = ready();
    s.0.capacity_applied(5, s.0.sale_capacity(5));
    another_machine(&mut s);
    assert!(s.tick().iter().any(|action| matches!(action,
        Action::SaleCapacity { body } if body["sale_blocked"][MODEL] == "another machine is registered for this wallet")));
}

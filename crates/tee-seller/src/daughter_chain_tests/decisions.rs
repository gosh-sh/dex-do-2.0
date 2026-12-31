//! Earlier decisions and release records read again later: an old decision keeps its own view,
//! one release ID has one set of metadata, and a release counts only on all its contracts.

use super::*;
use crate::daughter::Appraiser;

/// SSSC-07, Extensions X12: an earlier decision's view still names its own selection,
/// policy and admissions after a newer selection and the release's retirement, and a new
/// appraisal does not replace it; an old view with a newer fact in it, or without its own
/// selection in the supplied history, does not hold.
#[test]
fn an_earlier_decision_keeps_its_own_view_under_a_newer_selection() {
    let m = manifest(Some(MINER));
    let facts = vlek_facts(&m);
    let mut newer_policy = synthetic::trust();
    newer_policy.snp.platforms[0].ark_sha256 = [0; 32];
    let rule = serde_json::to_value(&newer_policy).unwrap();
    let (newer_wasm, newer_hash) = fx::rules_wasm("snp:*:*", 0, false, rule.clone(), rule);
    let first = fx::account_init(&snp(), &[0x5d; 32], &pinned_wasm().1);
    let newer = fx::code_selected(&snp(), &[0x6d; 32], &newer_hash);
    let history = [first.clone(), newer.clone()];
    let view_of = |trust: &Trust, rows: &[Event]| {
        DaughterAppraiser::authorized(trust, &release(), &m, &facts, rows, NOW)
            .unwrap()
            .view(&[1; 32])
            .unwrap()
    };
    let old = view_of(&vlek_trust(), std::slice::from_ref(&first));
    let fresh = view_of(
        &Trust {
            critical_at: 0,
            verifier_wasm: newer_wasm,
        },
        &history,
    );
    let policy = &old.policies[0];
    assert_eq!(policy.selection, checkpoint(&first).unwrap());
    assert_eq!(
        policy.policy_sha256,
        tee_miner_verifier::policy_hash(&synthetic::trust()).unwrap()
    );
    assert_eq!(
        fresh.policies[0].policy_sha256,
        tee_miner_verifier::policy_hash(&newer_policy).unwrap()
    );
    let mut later = facts.clone();
    later.push(fx::daughter_retiring(&k3(), &RELEASE, NOW - 1));
    let holds = |view: &AppraisalView, rows: &[Event]| view_holds(view, &snp(), rows, &[&later]);
    assert!(holds(&old, &history));
    assert!(holds(&fresh, &history));
    // The old decision is history, not a current authority.
    assert!(DaughterAppraiser::authorized(
        &vlek_trust(),
        &release(),
        &m,
        &later,
        std::slice::from_ref(&first),
        NOW
    )
    .is_none());
    let mut mixed = old.clone();
    mixed.policies[0].selection = fresh.policies[0].selection;
    assert!(!holds(&mixed, &history));
    let mut mixed = old.clone();
    mixed.policies[0].code_hash = newer_hash;
    assert!(!holds(&mixed, &history));
    assert!(!holds(&old, &[newer]));
}

/// SSSC-09, market K3: a release ID published again with other metadata neither replaces the
/// first record nor loses its retirement: no reading of K3 authorizes either of them.
#[test]
fn a_release_id_published_again_is_authorized_under_neither_record() {
    let m = manifest(Some(MINER));
    let mut changed = DaughterManifest::from_canonical(&m).unwrap();
    changed.build_evidence_sha256 = [0x17; 32];
    let changed = changed.to_canonical();
    let t = vlek_trust();
    let retiring = fx::daughter_retiring(&k3(), &RELEASE, NOW);
    for first in [&m, &changed] {
        assert!(authorized(&t, first, &vlek_facts(first), &[opened()]));
    }
    for retired in [false, true] {
        let mut facts = vlek_facts(&m);
        if retired {
            facts.push(retiring.clone());
        }
        facts.extend(vlek_facts(&changed));
        for m in [&m, &changed] {
            assert!(
                !authorized(&t, m, &facts, &[opened()]),
                "retired: {retired}"
            );
        }
        assert!(admission(&k3(), &RELEASE, &facts).is_none());
    }
}

/// SSSC-09, market K3, K4, R7: a daughter release is used only when the code store admitted it,
/// the platform verifier's selection opens, and the module's order contract installed it with the
/// release's own service binding; any two of the three are not enough.
#[test]
fn a_release_delivered_to_only_some_of_its_contracts_is_not_used() {
    let m = manifest(Some(MINER));
    let order_contract = delivery().order_contract;
    let binding = sha256(&release().service_binding().to_canonical());
    let installed = fx::event(
        &order_contract,
        ORDER_ADMITTED,
        &[
            fx::data("hosting_profile_sha256", &[0x9d; 32]),
            fx::num("module_generation", 1),
            fx::data("module_release_id", &[0x24; 32]),
            fx::data("provider_name", b"vpsbg"),
            fx::data("release_id", &RELEASE),
            fx::data("service_binding_sha256", &binding),
        ],
        20,
    );
    for delivered in 0..8u8 {
        let has = |target: u8| delivered & (1 << target) != 0;
        let mut code_store = vlek_facts(&m);
        if !has(0) {
            code_store.remove(0);
        }
        let selection = opened();
        let selections = if has(1) {
            std::slice::from_ref(&selection)
        } else {
            &[]
        };
        let orders = if has(2) {
            std::slice::from_ref(&installed)
        } else {
            &[]
        };
        let appraised = authorized(&vlek_trust(), &m, &code_store, selections);
        let served = serving(&release(), &order_contract, &RELEASE, orders, NOW).is_some();
        assert_eq!((appraised, served), (has(0) && has(1), has(2)));
        assert_eq!(appraised && served, delivered == 7, "{delivered:03b}");
    }
}

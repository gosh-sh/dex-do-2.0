//! Extensions X12, GOSH Sandbox S3: the policy that the daughter applies is that of its image's
//! verifier executable. A proved selection whose record holds another policy withholds new
//! sensitive work, also when nothing else of the executable differs.
use super::*;
use serde_json::json;
use tee_seller::policy_opening::policy_opening;

#[tokio::test]
async fn a_selection_of_another_policy_withholds_new_work() {
    let s = setup();
    let w = PolicyWorld::new(&s).await;
    let rules =
        |floor: u64| events::rules_wasm("snp:*:*", 0, false, json!({}), json!({ "floor": floor }));
    let (applied, other) = (rules(7), rules(8));
    let opened = |(wasm, hash): &(Vec<u8>, [u8; 32])| policy_opening(wasm, hash).unwrap();
    let mut same = opened(&other);
    assert_ne!(same, opened(&applied));
    same.current = opened(&applied).current;
    assert_eq!(same, opened(&applied));

    let first = events::code_selected(&w.snp, &[0x5d; 32], &applied.1);
    let changed = events::code_selected(&w.snp, &[0x5e; 32], &other.1);
    let again = events::code_selected(&w.snp, &[0x5f; 32], &applied.1);
    let cases = [
        (vec![first.clone()], true),
        (vec![first.clone(), changed.clone()], false),
        (vec![first, changed, again], true),
    ];
    for (selections, admitted) in cases {
        let wasm = Some(applied.0.clone());
        let c = w.chain(&w.pending, &w.admitted, &selections, wasm.clone());
        assert_eq!(c.pending_order(&w.order).await.is_some(), admitted);
        let c = w.chain(&w.active, &w.admitted, &selections, wasm);
        assert_eq!(c.delivery(&w.order).await.is_some(), admitted);
    }
}

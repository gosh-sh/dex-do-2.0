use super::*;

/// Security Protocol S8: `AttestationOpening.collateral` is an array of exactly one element. The
/// same signed Boot without an element or with the element twice is not appraised.
#[test]
fn a_boot_is_appraised_only_with_exactly_one_collateral_element() {
    let p = placement(synthetic::CSP_ID.as_bytes());
    let one = synthetic::collateral();
    for (elements, appraised) in [
        (vec![one.clone()], true),
        (vec![], false),
        (vec![one.clone(), one], false),
    ] {
        let answer = response(&boot(p.clone()), STAGE_BOOT, &CHALLENGE, &elements);
        let opening = check_boot(&answer, &CHALLENGE, &scope(&p, &SPKI), &appraiser(), None);
        assert_eq!(opening.is_some(), appraised, "{}", elements.len());
    }
}

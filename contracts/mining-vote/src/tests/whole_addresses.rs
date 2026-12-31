//! K1 (`TEE_Market.md` §5.1): a contract compares whole addresses, because the DApp is not in the
//! formula of an account.
use super::*;

const OTHER: [u8; 32] = [0x99; 32];

/// The right account in another DApp, and another account of the right DApp.
fn halves(right: Address) -> [Address; 2] {
    [
        Address::new(OTHER, right.account_id()),
        Address::new(right.dapp_id(), OTHER),
    ]
}

#[test]
fn a_reclaim_comes_from_the_whole_address_of_the_boosts() {
    let (voted, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 2 * N, OPENED));
    let (decided, _) = ok(&voted, finalize(CLOSES));
    let call = reclaim(3, ID, CHOICE_YES, 2 * N, CLOSES);
    let internal = halves(boost(3)).map(|other| Caller::Internal(avm(other)));
    let external = Caller::External(boost(3).account_id());
    for stranger in internal.into_iter().chain([external]) {
        let mut wrong = call.clone();
        wrong.from = stranger;
        refused(&decided, wrong, status::UNAUTHORIZED);
    }
    let (_, returned) = ok(&decided, call);
    let returned = reply(&returned, boost(3), method::BOOSTS_RECLAIM_RESULT, 2 * N);
    assert!(returned.accepted);
}

#[test]
fn the_child_compares_the_root_and_itself_whole() {
    let mut elsewhere = deploy();
    elsewhere.to.dapp_id = OTHER;
    assert_refusal(
        &testing::init::<MiningVote>(elsewhere),
        status::UNAUTHORIZED,
    );

    let (voted, _) = ok(&fresh(), ballot(3, ID, CHOICE_YES, 0, 2 * N, OPENED));
    let queried = testing::call::<MiningVote>(&voted, finalize(CLOSES));
    let waiting = testing::state(&queried);
    let answer = population_callback(&queried, 10 * N, CLOSES);
    for other in halves(root()) {
        let mut wrong = answer.clone();
        wrong.from = Caller::Internal(avm(other));
        refused(&waiting, wrong, status::UNAUTHORIZED);
    }
    for other in halves(child(ID)) {
        let mut wrong = answer.clone();
        wrong.callback.as_mut().unwrap().cause_address = avm(other);
        refused(&waiting, wrong, status::UNAUTHORIZED);
    }
    assert!(data(&ok(&waiting, answer).0).decided);
}

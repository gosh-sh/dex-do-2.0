//! The aggregate size of each event of a proposal.
use super::*;

/// `TEE_Market.md` 3.1: the opened, vote and returned events of a proposal, whose fields all have a
/// fixed width, each fit the AVM limit of 500 bytes with their topic, name, field names and values.
#[test]
fn every_proposal_event_fits_the_avm_limit() {
    let mut longest = deploy();
    let mut names = Vec::new();
    let mut check = |out: &MessageOutput| {
        for e in &out.event_intents {
            assert!(!e.topics.is_empty(), "{}", e.event_name);
            assert!(
                testing::event_size(e) <= 500,
                "{} {}",
                e.event_name,
                testing::event_size(e)
            );
            names.push(e.event_name.clone());
        }
    };
    longest.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_REPLY_FUNDING)];
    let opened = testing::init::<MiningVote>(longest);
    check(&opened);
    let (raw, voted) = ok(
        &testing::state(&opened),
        ballot(3, ID, CHOICE_YES, 0, N, OPENED),
    );
    check(&voted);
    let (raw, decided) = ok(&raw, finalize(CLOSES));
    check(&decided);
    let mut applied = result_callback(&decided, 0);
    applied.balance = vec![
        (NACKL_CURRENCY_ID, N),
        (SHELL_CURRENCY_ID, 100 * tee_market_api::ROOT_REPLY_FUNDING),
    ];
    let (raw, acknowledged) = ok(&raw, applied);
    check(&acknowledged);
    let (_, returned) = ok(&raw, reclaim(3, ID, CHOICE_YES, N, CLOSES));
    check(&returned);
    names.sort();
    names.dedup();
    assert_eq!(
        names,
        [
            "tee.mining_vote.opened",
            "tee.mining_vote.returned",
            "tee.mining_vote.vote"
        ]
    );
}

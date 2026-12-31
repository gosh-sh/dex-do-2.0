//! The unused copy that publishes the code of the Boosts contract (`TEE_Market.md` §K2).
use super::*;
use tee_market_api::migration::SignedBoostsMigration;
use tee_market_api::{BoostsVote, BoostsVoteReclaim, FundedPropose, InitialVote, Propose};

/// M §K2: the copy refuses every declared method, `avm.receive`, a code upgrade and a callback. Each
/// call is well-formed and comes from the caller that a live Boosts expects.
#[test]
fn the_unused_copy_refuses_every_call() {
    let child = a(60);
    let record = VoteRecord {
        id: 3,
        proposal: child,
        choice: CHOICE_YES,
        locked: 5,
        free: 0,
    };
    let pending = |reclaim| PendingVote {
        callback_id: 1 + u64::from(reclaim),
        record,
        reclaim,
    };
    let mut live = state(&installed(5, 1_000));
    live.locked = tee_market_api::MIN_BALLOT;
    live.votes = vec![VoteRecord { id: 4, ..record }];
    live.pending_votes = vec![pending(false), pending(true)];
    let live = [&[ROLE_BOOSTS][..], &live.to_bytes()].concat();

    let ballot = BoostsVote {
        id: 3,
        proposal: child,
        choice: CHOICE_YES,
        amount: tee_market_api::MIN_BALLOT,
        wallet_key: KEY,
    };
    let proposal = FundedPropose {
        proposal: Propose {
            endpoint: b"https://provider.example/v1".to_vec(),
            action: tee_market_api::ACTION_ADMIT,
            choice: CHOICE_YES,
            wallet_key: KEY,
            amount: 5,
            request_id: 0,
        },
        business_funding: 1,
    };
    let answer = |accepted| VoteResult {
        id: 3,
        choice: CHOICE_YES,
        locked: 5,
        amount: 5,
        accepted,
    };
    let reclaim = BoostsVoteReclaim {
        id: 4,
        wallet_key: KEY,
    };
    let credit = IdleCredit {
        earned_from: 0,
        earned_to: 1,
    };
    let initial = InitialVote {
        request_id: 1,
        vote: ballot,
    };
    // The answer of the Root to the initial join, which only a Boosts that has just joined expects.
    let joining = testing::state(&deploy_by(Caller::Internal(avm(wallet()))));
    let joined = (EPOCH_BLOCKS, 0u8).to_body();
    let empty = common::abi_bytes(&[]);
    // A migration record of zero bytes.
    let migration = common::abi_bytes(&[0; 429]);
    assert!(SignedBoostsMigration::from_body(&migration).is_ok());
    let calls = [
        (wallet(), method::BOOSTS_PROPOSE, proposal.to_body()),
        (child, method::BOOSTS_INITIAL_VOTE, initial.to_body()),
        (wallet(), method::BOOSTS_BUY, buy_at(5, 1, NOW, 1).body),
        (wallet(), method::BOOSTS_COUNTS, counts(1, 0)),
        (wallet(), method::BOOSTS_WITHDRAW, KEY.to_body()),
        (root(), method::BOOSTS_NACKL, reply(1_000, 1, 0).body),
        (wallet(), method::BOOSTS_PAID, delivery_body(1, 5)),
        (wallet(), method::BOOSTS_GET_REWARD, empty.clone()),
        (wallet(), method::BOOSTS_VOTE, ballot.to_body()),
        (wallet(), method::BOOSTS_VOTE_RECLAIM, reclaim.to_body()),
        (child, method::BOOSTS_VOTE_RESULT, answer(true).to_body()),
        (
            child,
            method::BOOSTS_RECLAIM_RESULT,
            answer(false).to_body(),
        ),
        (root(), method::BOOSTS_IDLE_CREDIT, credit.to_body()),
        (root(), method::BOOSTS_INITIAL_JOINED, joined),
        (wallet(), method::BOOSTS_MIGRATION_CHECK_KEY, empty.clone()),
        (a(9), method::BOOSTS_MIGRATION_SET, migration),
        (wallet(), method::BOOSTS_MIGRATION_FUND, empty.clone()),
        (wallet(), method::BOOSTS_MIGRATION_CANCEL, empty),
        (a(9), method::RECEIVE, tee_market_api::RECEIVE_BODY.to_vec()),
        (wallet(), method::CODE_UPGRADE, acug(9, 7)),
    ];
    let declared = include_str!("../../avm-contract.toml");
    let declared = declared.matches("[[abi.methods]]").count();
    assert_eq!(calls.len(), declared + 2);
    let copy = [ROLE_PUBLICATION];
    for (who, m, body) in calls {
        let c = at(who, m, body, 10, RICH);
        let expects = if m == method::BOOSTS_INITIAL_JOINED {
            &joining
        } else {
            &live
        };
        let taken = call(expects, c.clone()).status_code;
        assert!(![status::MALFORMED, status::UNAUTHORIZED].contains(&taken));
        assert_ne!(refused(&copy, c), 0, "method {m:#x}");
    }
    let mut callback = at(root(), method::ROOT_TAP_REWARD, Vec::new(), 10, RICH);
    callback.body.clear();
    callback.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code: status::NOT_COVERED,
    });
    assert_eq!(call(&live, callback.clone()).status_code, 0);
    assert_ne!(refused(&copy, callback), 0);
}

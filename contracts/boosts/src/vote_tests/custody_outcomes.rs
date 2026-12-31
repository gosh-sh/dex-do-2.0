//! What becomes of the NACKL of a vote or a proposal, against the real root and the real child where
//! their order matters (`TEE_Boosts_NACKL_Vote.md` §3 and §4).
use super::*;
use mining_root::MiningRoot;
use mining_vote::MiningVote;
use tee_market_api::{k1, FundedPropose, Propose, ACTION_ADMIT, ACTION_REMOVE};

fn shared() -> tee_market_api::Shared {
    let mut ids = testing::ids();
    ids.packages.boosts = wallet::boosts_code().package_id;
    k1::shared(&testing::DAPP, &ids)
}

fn published(out: &MessageOutput, name: &str) -> EventIntent {
    let mut events = out.event_intents.iter();
    events.find(|e| e.event_name == name).expect(name).clone()
}

/// The deployed root, whose Mamaboards hold 5 N, and the event with the package of its children.
fn deployed_root() -> (Vec<u8>, EventIntent) {
    let shared = shared();
    let out = testing::init::<MiningRoot>(Call::new(
        avm(root()),
        Caller::Internal(avm(k1::multisig(&shared))),
        0,
        testing::envelope(
            shared.ids.packages.mining_root,
            shared.gosh,
            k1::MINING_ROOT_SALT,
            &k1::shared_init(&shared),
        ),
        7_000,
    ));
    let mut state = legacy_root_fixture(&testing::state(&out));
    state.total_locked = 5 * N;
    let factory = published(&out, tee_market_api::event::ROOT_VOTE_FACTORY);
    (state.to_bytes(), factory)
}

/// The message as its receiver gets it from `sender`.
fn arrived(sender: Address, message: &OutboundIntent, time: u32) -> Call {
    let mut c = Call::new(
        message.destination,
        Caller::Internal(avm(sender)),
        message.method_id,
        message.body.clone(),
        time,
    );
    c.value = message
        .extra
        .iter()
        .map(|v| (v.currency_id, v.amount))
        .collect();
    c.balance = vec![
        (NACKL_CURRENCY_ID, 5 * N),
        (SHELL_CURRENCY_ID, 2 * tee_market_api::PROPOSAL_CREATION_FEE),
    ];
    c
}

fn proposal_of(action: u8, wallet_key: [u8; 32], amount: u128) -> Propose {
    Propose {
        endpoint: b"https://provider.example/v1".to_vec(),
        action,
        choice: CHOICE_YES,
        wallet_key,
        amount,
        request_id: 5,
    }
}

/// M §G6: a vote pays its route, 0.01 SHELL for the answer of the child and the callback fee.
#[test]
fn a_vote_needs_its_route_its_answer_and_its_callback() {
    let s = locked(2 * N);
    let funded = |shell| {
        let mut c = vote(3, N);
        c.balance = vec![(SHELL_CURRENCY_ID, shell)];
        c
    };
    assert_eq!(
        refused(&s, funded(tee_market_api::BOOSTS_VOTE_FUNDING - 1)),
        1_007
    );
    let (after, out) = ok(&s, funded(tee_market_api::BOOSTS_VOTE_FUNDING));
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(state(&after).locked, N);
}

/// MK-11.184.03: NACKL that comes back after a withdrawal is paid by one later withdrawal.
#[test]
fn nackl_returned_after_a_withdrawal_is_paid_by_one_later_withdrawal() {
    let s = ok(&holding(), withdraw()).0;
    let s = ok(&s, reclaim(3)).0;
    let returned = result(
        method::BOOSTS_RECLAIM_RESULT,
        3,
        CHOICE_YES,
        450 * N,
        450 * N,
        true,
        450 * N,
    );
    let s = ok(&s, returned).0;
    let (s, first) = ok(&s, withdraw());
    let paid: Vec<_> = first
        .outbound_intents
        .iter()
        .filter(|m| m.destination == avm(wallet()))
        .flat_map(|m| m.extra.iter().map(|c| (c.currency_id, c.amount)))
        .collect();
    assert_eq!(paid, [(NACKL_CURRENCY_ID, 450 * N)]);
    let (_, second) = ok(&s, withdraw());
    assert!(second.outbound_intents.is_empty());
}

/// MK-11.184.03: the child's answer to a vote may come after the root has applied the result. It
/// settles that vote once, and the ballot then comes back whole.
#[test]
fn an_answer_delayed_past_the_applied_result_settles_its_vote_once() {
    let (root_state, factory) = deployed_root();
    let key = [8; 32];
    let proposer = k1::boosts(&shared(), &k1::wallet(&shared(), &key));
    let mut create = Call::new(
        avm(root()),
        Caller::Internal(avm(proposer)),
        method::ROOT_PROPOSE,
        proposal_of(ACTION_ADMIT, key, N).to_body(),
        7_000,
    );
    create.value = vec![
        (NACKL_CURRENCY_ID, N),
        (
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT,
        ),
    ];
    create.balance = create.value.clone();
    let created = testing::call::<MiningRoot>(&root_state, create);
    let root_state = testing::state(&created);
    let deploy = &created.outbound_intents[0];
    let child = addr(deploy.destination);
    let opened = testing::init::<MiningVote>(arrived(root(), deploy, 7_000));
    let opening = published(&opened, tee_market_api::event::MINING_VOTE_OPENED);

    let ballot = BoostsVote {
        id: 1,
        proposal: child,
        choice: CHOICE_YES,
        amount: 3 * N,
        wallet_key: KEY,
    };
    let voted = testing::call_with_events::<Boosts>(
        &locked(5 * N),
        from(wallet(), method::BOOSTS_VOTE, ballot.to_body(), vec![]),
        &[(root(), factory), (child, opening)],
    );
    let sent = arrived(me(), &voted.outbound_intents[0], 7_000);
    let taken = testing::call::<MiningVote>(&testing::state(&opened), sent);
    let answer = &taken.outbound_intents[0];

    // The vote closes and the root applies its result while the answer is on its way.
    let closing = 7_000 + tee_market_api::VOTE_PERIOD_S;
    let mut finalize = Call::new(
        avm(child),
        Caller::Internal(avm(wallet())),
        method::MINING_VOTE_FINALIZE,
        common::abi_bytes(&[]),
        closing,
    );
    finalize.value = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::provider_funding::FINALIZE_FUNDING,
    )];
    finalize.balance = vec![(NACKL_CURRENCY_ID, 4 * N), (SHELL_CURRENCY_ID, RICH)];
    let asked = testing::call::<MiningVote>(&testing::state(&taken), finalize);
    let handler = asked.callback_intents[0].handler_method_id;
    let question = arrived(child, &asked.outbound_intents[0], closing);
    let population =
        testing::call_with_callback_request::<MiningRoot>(&root_state, question, handler);
    let mut told = Call::new(
        avm(child),
        Caller::Internal(avm(root())),
        handler,
        population.callback_result_body,
        closing,
    );
    told.balance = vec![(NACKL_CURRENCY_ID, 4 * N), (SHELL_CURRENCY_ID, RICH)];
    told.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(child),
        status_code: 0,
    });
    let ended = testing::call::<MiningVote>(&testing::state(&asked), told);
    let decision = arrived(child, &ended.outbound_intents[0], closing);
    let applied = testing::call::<MiningRoot>(&root_state, decision);
    let decided = published(&applied, "tee.mining_root.decided");
    assert_eq!(testing::field(&decided, "accepted"), Some(1));

    let late = arrived(child, answer, closing + 1);
    let (settled, _) = ok(&testing::state(&voted), late.clone());
    let record = VoteRecord {
        id: 1,
        proposal: child,
        choice: CHOICE_YES,
        locked: 3 * N,
        free: 0,
    };
    assert_eq!(state(&settled).votes, [record]);
    assert!(state(&settled).pending_votes.is_empty());
    assert_eq!(refused(&settled, late), status::UNAUTHORIZED);
    let (asking, request) = ok(&settled, reclaim(1));
    let request = arrived(me(), &request.outbound_intents[0], closing + 1);
    let returned = testing::call::<MiningVote>(&testing::state(&ended), request);
    let returned = arrived(child, &returned.outbound_intents[0], closing + 1);
    let back = state(&ok(&asking, returned).0);
    assert_eq!((back.locked, back.committed()), (5 * N, 0));
}

/// MK-12.184.02: the root refuses the removal of an endpoint that it does not list and changes no
/// counter. The callback of the refusal puts the initial ballot back into the lock, once.
#[test]
fn a_refused_proposal_returns_its_ballot_once() {
    let business_funding = tee_market_api::PROPOSAL_CREATION_FEE + 100 * ROOT_REPLY_FUNDING;
    let body = FundedPropose {
        proposal: proposal_of(ACTION_REMOVE, KEY, 2 * N),
        business_funding,
    };
    let mut propose = from(
        wallet(),
        method::BOOSTS_PROPOSE,
        body.to_body(),
        vec![(SHELL_CURRENCY_ID, business_funding)],
    );
    propose.balance = vec![(SHELL_CURRENCY_ID, 2 * business_funding)];
    let request = propose.created_lt;
    let (waiting, out) = ok(&locked(5 * N), propose);
    assert_eq!(state(&waiting).locked, 3 * N);
    let sent = arrived(me(), &out.outbound_intents[0], 7_000);
    let root_state = deployed_root().0;
    let refusal = testing::call::<MiningRoot>(&root_state, sent.clone());
    assert_eq!(refusal.status_code, status::MALFORMED);
    assert!(refusal.state_update.is_none() && refusal.outbound_intents.is_empty());
    let mut admission = Propose::from_body(&sent.body).unwrap();
    admission.action = ACTION_ADMIT;
    let mut admitted = sent.clone();
    admitted.body = admission.to_body();
    assert_eq!(
        testing::call::<MiningRoot>(&root_state, admitted).status_code,
        0
    );

    let mut callback = from(root(), request, vec![], sent.value);
    callback.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(me()),
        status_code: refusal.status_code,
    });
    let (after, out) = ok(&waiting, callback.clone());
    let restored = state(&after);
    assert_eq!((restored.locked, restored.committed()), (5 * N, 0));
    assert!(restored.pending_votes.is_empty());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    assert_eq!(refused(&after, callback), status::UNAUTHORIZED);
}

/// B §6: the events of a taken and of a returned vote name their fields in sorted order and take at
/// most 500 bytes.
#[test]
fn vote_events_are_sorted_and_at_most_500_bytes() {
    const ALL: u128 = u128::MAX;
    let s = ok(&locked(ALL), vote(u64::MAX, ALL)).0;
    let (s, taken) = ok(&s, voted(u64::MAX, CHOICE_YES, ALL, ALL));
    let s = ok(&s, reclaim(u64::MAX)).0;
    let method = method::BOOSTS_RECLAIM_RESULT;
    let back = result(method, u64::MAX, CHOICE_YES, ALL, ALL, true, ALL);
    let (_, returned) = ok(&s, back);
    for (out, name) in [
        (taken, "tee.boosts.vote"),
        (returned, "tee.boosts.vote_returned"),
    ] {
        let event = published(&out, name);
        let fields: Vec<_> = testing::fields(&event).into_iter().map(|f| f.0).collect();
        assert!(fields.is_sorted(), "{name}: {fields:?}");
        assert!(testing::event_size(&event) <= 500, "{name}");
    }
}

//! The proposals that the root deploys and what their results do to the windows of an endpoint
//! (`TEE_Market.md` K1, `TEE_Boosts_NACKL_Vote.md` §1, §3, §4 and §5).
use super::*;

/// K1: the salt and the init data of a proposal and its account, written out by hand.
#[test]
fn a_proposal_is_deployed_with_the_canonical_init_data_at_the_address_of_its_formula() {
    const PACKAGE: [u8; 32] = [0xc1; 32];
    let identity = shared();
    let mut state = st(&fresh());
    state.vote_code.package_id = PACKAGE;
    state.votes.proposals = vote::Proposals {
        next_id: 0x0102,
        open: 0,
    }
    .to_bytes();
    let request = Propose {
        amount: 5,
        request_id: 77,
        choice: 2,
        wallet_key: [7; 32],
        endpoint: b"https://provider-1.example/v1".to_vec(),
        action: 1,
    };
    let proposer = k1::boosts(&identity, &k1::wallet(&identity, &[7; 32]));
    let mut call = at(proposer, method::ROOT_PROPOSE, request.to_body(), 10, T0);
    call.value = vec![
        (NACKL_CURRENCY_ID, 5),
        (
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT,
        ),
    ];
    let out = ok(&state.to_bytes(), call).1;
    let deploy = &out.outbound_intents[0];

    // Book, Boosts, code store, order, root, parameters, Nitro, SNP, TDX, wallet and catalog.
    let packages = [26, 31, 21, 29, 30, 28, 24, 22, 23, 27, 32].map(|id| [id; 32]);
    let ballot = [
        &[1u8][..],
        &77u64.to_le_bytes(),
        &[7; 32],
        &[2],
        &5u128.to_le_bytes(),
    ]
    .concat();
    let init = [
        &packages.concat()[..],
        &identity.root_account,
        &29u32.to_le_bytes(),
        b"https://provider-1.example/v1",
        &[1],
        &(T0 + 604_800).to_le_bytes(),
        &ballot[..],
    ]
    .concat();
    assert_eq!(deploy.body[288..296], 0x0103u64.to_le_bytes());
    assert_eq!(deploy.body[296..], init);
    let hash = tee_market_api::blake3::hash;
    let account = [
        &b"AVM_ACCOUNT_ID"[..],
        &[0, 0],
        &PACKAGE,
        &me().account_id(),
        &[8, 0],
        &0x0103u64.to_le_bytes(),
        &hash(&init),
    ]
    .concat();
    let child = Address::new(identity.gosh, hash(&account));
    assert_eq!(deploy.destination, avm(child));
}

/// V §1: the package of the vote factory outlives an upgrade of the root, also when the new code
/// brings another one; the upgrade publishes no factory.
#[test]
fn an_upgrade_keeps_the_package_of_the_vote_factory() {
    const PACKAGE: [u8; 32] = [0xc1; 32];
    let mut root = st(&fresh());
    assert_ne!(mining_vote_code().package_id, PACKAGE);
    root.vote_code.package_id = PACKAGE;
    let deployed = |out: &MessageOutput, id| {
        let deploy = &out.outbound_intents[0];
        let terms = MiningVoteInit::from_bytes(&deploy.body[296..]).unwrap();
        let child = k1::mining_vote(&me(), &PACKAGE, id, &terms);
        assert_eq!(deploy.body[40..72], PACKAGE);
        assert_eq!(deploy.destination, avm(child));
    };
    let (s, before) = ok(&root.to_bytes(), propose(1, ACTION_ADMIT, T0));
    deployed(&before, 1);

    let target = [&b"ACUG"[..], &[9; 32], &[7; 32], &[0; 4]].concat();
    let multisig = k1::multisig(&shared());
    let (s, upgraded) = ok(&s, at(multisig, method::CODE_UPGRADE, target, 11, T0));
    assert!(upgraded.code_upgrade_intent.is_some());
    let published = |event: &EventIntent| event.event_name == "tee.mining_root.vote_factory";
    assert!(!upgraded.event_intents.iter().any(published));

    let (s, after) = ok(&s, propose(2, ACTION_ADMIT, T0));
    deployed(&after, 2);
    ok(&s, decision(&s, 1, true, 5_500, CLOSE));
}

/// V §3: action 1 admits an endpoint and action 2 removes it.
#[test]
fn action_1_admits_an_endpoint_and_action_2_removes_it() {
    let mut s = fresh();
    for (id, action, opened, removed) in [(1, 1, T0, None), (2, 2, CLOSE, Some(10_000))] {
        let request = propose(1, action, opened);
        assert_eq!(request.body[8 + endpoint(1).len()], action);
        s = ok(&s, request).0;
        let accepted = decision(&s, id, true, 1_500 + 4_000 * id as u32, opened + 604_800);
        s = ok(&s, accepted).0;
        let listed = st(&s).votes.listed;
        let [window] = &listed[..] else {
            panic!("one window")
        };
        assert_eq!(window.endpoint, hash(1));
        assert_eq!(window.admitted_epoch, 6_000);
        assert_eq!(window.removed.map(|(epoch, _)| epoch), removed);
    }
}

/// V §3: a creation commits a positive amount of NACKL.
#[test]
fn a_creation_that_commits_nothing_is_refused() {
    let created = |amount| {
        let mut call = propose(1, ACTION_ADMIT, T0);
        let mut request = Propose::from_body(&call.body).unwrap();
        request.amount = amount;
        call.body = request.to_body();
        call.value = vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT,
        )];
        if amount > 0 {
            call.value.insert(0, (NACKL_CURRENCY_ID, amount));
        }
        call
    };
    ok(&fresh(), created(1));
    refused(&fresh(), created(0), status::UNAUTHORIZED);
}

/// V §4: a result closes one open proposal, and the count of the open ones never goes below zero.
#[test]
fn a_result_is_refused_when_no_proposal_is_open() {
    let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let s = ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0;
    let proposals = st(&s).votes.proposals().unwrap();
    assert_eq!((proposals.next_id, proposals.open), (1, 0));
    refused(&s, decision(&s, 1, true, 5_501, CLOSE), status::MALFORMED);
}

/// V §5: a removal in the epoch of an admission leaves an empty window, in which nothing is eligible
/// and no idle second counts; a later admission in the same epoch opens the next window.
#[test]
fn a_removal_in_the_epoch_of_an_admission_leaves_an_empty_window() {
    const END: u32 = CLOSE + 20 + VOTE_PERIOD_S;
    let windows = |s: &[u8]| {
        let listed = st(s).votes.listed;
        let epochs = listed
            .iter()
            .map(|w| (w.admitted_epoch, w.removed.map(|(epoch, _)| epoch)));
        epochs.collect::<Vec<_>>()
    };
    let idle = |s: &[u8], seq, time| {
        let request = idle_call(
            seq,
            time,
            T0,
            time,
            IDLE_CODE,
            4 * tee_market_api::ROOT_IDLE_REPLY_FUNDING,
        );
        ok(s, request).1
    };
    let mut root = st(&fresh());
    root.votes.boosts_codes.push(BoostsCode {
        code: IDLE_CODE,
        from_epoch: 0,
        from_time: T0,
    });
    let mut s = root.to_bytes();
    for id in 1..=3 {
        s = ok(&s, endpoint_proposal(ACTION_ADMIT, id, 10, T0)).0;
    }
    s = ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0;
    s = touch(&s, 6_000, CLOSE + 10);
    for id in 4..=5 {
        s = ok(&s, endpoint_proposal(ACTION_REMOVE, id, 6_001, CLOSE + 20)).0;
    }
    for (id, seq, time) in [(4, 9_100, END), (2, 9_200, END + 1), (5, 9_300, END + 2)] {
        s = ok(&s, decision(&s, id, true, seq, time)).0;
    }
    assert_eq!(windows(&s), [(6_000, Some(10_000)), (10_000, Some(10_000))]);
    let votes = st(&s).votes;
    assert_eq!(votes.changes(), 4);
    assert!(votes.eligible(&hash(1), 9_000) && !votes.eligible(&hash(1), 10_000));
    let began = touch(&s, 10_000, END + 10);
    let first = (CLOSE + 10, END + 2);
    assert_idle_clips(&idle(&began, 10_001, END + 20), &[first]);

    let s = ok(&s, decision(&s, 3, true, 9_400, END + 3)).0;
    assert_eq!(
        windows(&s),
        [
            (6_000, Some(10_000)),
            (10_000, Some(10_000)),
            (10_000, None)
        ]
    );
    assert!(st(&s).votes.eligible(&hash(1), 10_000));
    let began = touch(&s, 10_000, END + 10);
    assert_idle_clips(
        &idle(&began, 10_001, END + 20),
        &[(CLOSE + 10, END + 3), (END + 10, END + 20)],
    );
}

/// V §3: the root keeps no record of a voter: the first ballots of a hundred keys take no more room
/// than that of one, and the state holds none of the keys or their addresses.
#[test]
fn a_first_ballot_leaves_no_record_of_its_voter_in_the_root() {
    let key = |n: u8| tee_market_api::blake3::hash(&[n]);
    let mut raw = fresh();
    let mut room = 0;
    for n in 1..=100 {
        let mut call = propose(n, ACTION_ADMIT, T0);
        let mut request = Propose::from_body(&call.body).unwrap();
        request.wallet_key = key(n);
        call.body = request.to_body();
        let voter = k1::boosts(&shared(), &k1::wallet(&shared(), &key(n)));
        call.from = Caller::Internal(avm(voter));
        raw = ok(&raw, call).0;
        if n == 1 {
            room = raw.len();
        }
        assert_eq!(raw.len(), room, "after {n} proposals");
    }
    assert_eq!(st(&raw).votes.proposals().unwrap().open, 100);
    for n in 1..=100 {
        let wallet = k1::wallet(&shared(), &key(n));
        let boosts = k1::boosts(&shared(), &wallet);
        for id in [
            key(n),
            wallet.dapp_id(),
            wallet.account_id(),
            boosts.dapp_id(),
            boosts.account_id(),
        ] {
            assert!(!raw.windows(32).any(|bytes| bytes == id), "key {n}");
        }
    }
}

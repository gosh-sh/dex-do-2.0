//! The class of the root's events (`TEE_Boosts_NACKL.md` §6).
use super::*;
use tee_market_api::{MiningVoteDecision, MiningVoteInit, Propose};

/// B §6: an external event of the root has the class 1300.
#[test]
fn every_external_event_has_the_class_1300() {
    let mut root = unconfigured();
    let mut names = std::collections::BTreeSet::new();
    let mut send = |message| {
        let (next, out) = ok(&root, message);
        root = next;
        for event in &out.event_intents {
            if event.kind == EventKind::External {
                assert_eq!(event.event_class, 1300, "{}", event.event_name);
                names.insert(event.event_name.clone());
            }
        }
        out
    };
    let configuration = config(1_000).to_body();
    send(call(multisig(), method::ROOT_SET_PARAMS, configuration, 1));
    let join = level(1, true, 0, 0);
    send(call(boosts(1), method::ROOT_LEVEL_TRANSITION, join, 10));
    let work = TapInput::from_body(&tap(1, 1_000, 0, 5)).unwrap();
    let ineligible = TapInput {
        provider: [0x5e; 32],
        ..work
    };
    let outdated = TapInput {
        code: [0x0c; 32],
        ..work
    };
    for tapped in [work, ineligible, outdated] {
        send(call(
            boosts(1),
            method::ROOT_GET_TAP,
            tapped.to_body(),
            1_010,
        ));
    }
    let claim = claim(1, 1_000, &[(0, 5)]);
    let claim = call(boosts(1), method::ROOT_TAP_REWARD, claim, 3_001);
    send(funded(claim));

    let request = Propose {
        amount: 1,
        request_id: 1,
        choice: 1,
        wallet_key: key(1),
        endpoint: b"https://provider.example/v1".to_vec(),
        action: 1,
    };
    let mut request = call(boosts(1), method::ROOT_PROPOSE, request.to_body(), 3_002);
    request.value = vec![
        (NACKL_CURRENCY_ID, 1),
        (
            SHELL_CURRENCY_ID,
            tee_market_api::PROPOSAL_CREATION_ATTACHMENT,
        ),
    ];
    let opened = send(request);
    let deploy = &opened.outbound_intents[0];
    let result = MiningVoteDecision {
        terms: MiningVoteInit::from_bytes(&deploy.body[296..]).unwrap(),
        id: 1,
        accepted: false,
        yes: 1,
        no: 0,
        supply: 330_000,
    };
    let child = addr(deploy.destination);
    let result = result.to_body();
    let closed = T0 + 604_800;
    send(at(child, method::ROOT_VOTE_DECIDED, result, 3_003, closed));

    let codes = vec![[1u8; 32]].to_body();
    send(call(
        multisig(),
        method::ROOT_SET_BOOSTS_CODES,
        codes,
        3_004,
    ));
    let lock = common::abi_bytes(b"{}");
    send(call(multisig(), method::LOCK_CODE, lock, 3_005));

    let every = [
        "tee.code.locked",
        "tee.mining_root.boosts_codes",
        "tee.mining_root.counts",
        "tee.mining_root.decided",
        "tee.mining_root.epoch",
        "tee.mining_root.ineligible",
        "tee.mining_root.level",
        "tee.mining_root.outdated",
        "tee.mining_root.paid",
        "tee.mining_root.proposal",
        "tee.mining_root.reward",
        "tee.mining_root.reward_forwarded",
        "tee.mining_root.share",
        "tee.mining_root.tap",
    ];
    assert!(names.iter().eq(every.iter()), "{names:?}");
}

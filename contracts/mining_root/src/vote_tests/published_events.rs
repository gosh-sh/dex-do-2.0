//! The events of governance and of the vote as the canon writes them.
use super::*;

const FACTORY: &str = "tee.mining_root.vote_factory";

fn from_multisig(method: u64, body: Vec<u8>) -> Call {
    at(k1::multisig(&shared()), method, body, 10, T0)
}

/// V §1: the root publishes the package of its vote factory once, and its children live at the
/// address that this package gives.
#[test]
fn the_vote_factory_is_published_once_by_init() {
    let (_, init) = unconfigured_root();
    let published: Vec<_> = init
        .event_intents
        .iter()
        .filter(|event| event.event_name == FACTORY)
        .collect();
    let [factory] = published[..] else {
        panic!("one factory event: {init:?}")
    };
    assert_eq!(factory.kind, EventKind::Internal);
    assert_eq!(factory.topics, [me().0.to_vec()]);
    let [(name, package)] = &testing::fields(factory)[..] else {
        panic!("one field: {factory:?}")
    };
    assert_eq!(name, "package");
    let package = package.as_slice().try_into().unwrap();

    let (open, proposed) = ok(&fresh(), propose(1, ACTION_ADMIT, T0));
    let deploy = &proposed.outbound_intents[0];
    let terms = MiningVoteInit::from_bytes(&deploy.body[296..]).unwrap();
    let child = k1::mining_vote(&me(), &package, 1, &terms);
    assert_eq!(deploy.destination, avm(child));

    let upgrade = [&b"ACUG"[..], &[9; 32], &[7; 32], &[0; 4]].concat();
    let config = RewardConfig::genesis(T0).to_body();
    for later in [
        proposed,
        ok(&open, decision(&open, 1, true, 5_500, CLOSE)).1,
        ok(&open, from_multisig(method::ROOT_SET_PARAMS, config)).1,
        ok(&open, from_multisig(method::CODE_UPGRADE, upgrade)).1,
    ] {
        assert!(!later.event_intents.is_empty());
        assert!(later.event_intents.iter().all(|e| e.event_name != FACTORY));
    }
}

/// V §5: the class and the name of the event of a change.
#[test]
fn a_change_of_the_list_emits_the_canonical_eligibility_class() {
    let open = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let (_, out) = ok(&open, decision(&open, 1, true, 5_500, CLOSE));
    let internal = out
        .event_intents
        .iter()
        .filter(|event| event.kind == EventKind::Internal)
        .map(|event| (event.event_class, event.event_name.as_str()));
    assert_eq!(
        internal.collect::<Vec<_>>(),
        [(0x817e_f8b7_0a62_ef84, "tee.mining_root.eligibility")]
    );
}

/// B §6: every event names its fields in sorted order and takes at most 500 bytes, here with the
/// longest endpoint and the largest amounts.
#[test]
fn governance_and_vote_events_are_sorted_and_at_most_500_bytes() {
    let label = "a".repeat(60);
    let endpoint = alloc::format!("https://{label}.{label}.{label}.{}.example", "a".repeat(56));
    assert_eq!(endpoint.len(), 255);
    let mut request = propose(1, ACTION_ADMIT, T0);
    let mut longest = Propose::from_body(&request.body).unwrap();
    longest.endpoint = endpoint.into_bytes();
    request.body = longest.to_body();
    let (open, proposed) = ok(&fresh(), request);
    let mut result = decision(&open, 1, true, 5_500, CLOSE);
    let mut largest = MiningVoteDecision::from_body(&result.body).unwrap();
    (largest.yes, largest.no, largest.supply) = (u128::MAX, u128::MAX, u128::MAX);
    result.body = largest.to_body();

    let config = RewardConfig {
        reward_sum: u128::MAX,
        reward_adjustment: u128::MAX,
        ..RewardConfig::genesis(u32::MAX)
    };
    let codes = vec![[1u8; 32], [2; 32]];
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
    let governed = |method, body| ok(&open, from_multisig(method, body)).1;
    for (name, out) in [
        ("tee.mining_root.proposal", proposed),
        ("tee.mining_root.decided", ok(&open, result).1),
        (
            "tee.mining_root.reward",
            governed(method::ROOT_SET_PARAMS, config.to_body()),
        ),
        (
            "tee.mining_root.boosts_codes",
            governed(method::ROOT_SET_BOOSTS_CODES, codes.to_body()),
        ),
        (
            "tee.mining_root.boost_public_key",
            governed(method::ROOT_SET_BOOST_PUBLIC_KEY, key.to_bytes().to_body()),
        ),
    ] {
        let event = out.event_intents.iter().find(|e| e.event_name == name);
        let event = event.expect(name);
        let fields: Vec<_> = testing::fields(event).into_iter().map(|f| f.0).collect();
        assert!(fields.is_sorted(), "{name}: {fields:?}");
        assert!(testing::event_size(event) <= 500, "{name}");
    }
}

#[test]
fn the_eligibility_history_has_no_entry_for_a_duplicate_admission_or_a_negative_vote() {
    let mut raw = fresh();
    for (i, (action, approved, block, expected)) in [
        (ACTION_ADMIT, true, 4100, Some((5000, u64::MAX))),
        (ACTION_ADMIT, true, 5600, None),
        (ACTION_ADMIT, false, 5700, None),
        (ACTION_REMOVE, true, 8500, Some((5000, 9000))),
        (ACTION_ADMIT, true, 11100, Some((12000, u64::MAX))),
    ]
    .into_iter()
    .enumerate()
    {
        let id = i as u64 + 1;
        let time = match id {
            1..=3 => CLOSE + i as u32,
            4 => CLOSE + VOTE_PERIOD_S + 4,
            _ => CLOSE + 2 * VOTE_PERIOD_S + 6,
        };
        if id == 1 {
            for j in 0..3 {
                raw = ok(
                    &raw,
                    endpoint_proposal(ACTION_ADMIT, 11 + j, 8 + j as u32, T0 + j as u32),
                )
                .0;
            }
        } else if id >= 4 {
            raw = touch(&raw, block - 1100, time - VOTE_PERIOD_S - 1);
            raw = ok(&raw, propose(1, action, time - VOTE_PERIOD_S)).0;
        }
        let (after, out) = ok(&raw, decision(&raw, id, approved, block, time));
        let mut records = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::ROOT_ELIGIBILITY);
        if let Some((from, to)) = expected {
            let intent = records.next().unwrap();
            assert_eq!(intent.kind, EventKind::Internal);
            assert_eq!(intent.topics, [me().0.to_vec()]);
            let version = st(&raw).votes.changes() + 1;
            assert_eq!(st(&after).votes.changes(), version);
            assert_eq!(
                testing::fields(intent),
                [
                    ("admitted_epoch".into(), u64::to_le_bytes(from).to_vec()),
                    ("endpoint".into(), hash(1).to_vec()),
                    ("removed_epoch".into(), to.to_le_bytes().to_vec()),
                    ("seq".into(), version.to_le_bytes().to_vec())
                ]
            );
        } else {
            assert_eq!(st(&after).votes.changes(), st(&raw).votes.changes());
            assert_eq!(st(&after).votes.listed.len(), st(&raw).votes.listed.len());
        }
        assert!(records.next().is_none());
        raw = after;
    }
    assert_eq!(st(&raw).votes.changes(), 3);
}

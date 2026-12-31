use super::*;
use avm_contract_sdk::{decode_message_input, encode_message_output, AccountAddress};
use common::testing::{self, Call};
use tee_market_api::Decode;
const PACKAGE: Hash = [8; 32];
const PROVIDER: Hash = [4; 32];
fn root() -> Address {
    Address::new([9; 32], [7; 32])
}
fn avm(a: Address) -> AccountAddress {
    AccountAddress {
        dapp_id: a.dapp_id(),
        account_id: a.account_id(),
    }
}
fn dest() -> Address {
    k1::provider_eligibility(&root(), &PACKAGE, &PROVIDER)
}
fn mk(revision: u64, action: u8) -> Observation {
    Observation { revision, action }
}
fn deploy(caller: Caller, owner: Hash, salt: &[u8], to: Address, init: &[u8]) -> Call {
    Call::new(
        avm(to),
        caller,
        0,
        testing::envelope(PACKAGE, owner, salt, init),
        1000,
    )
}
fn canonical() -> Call {
    let mut c = deploy(
        Caller::Internal(avm(root())),
        root().account_id(),
        &k1::provider_eligibility_salt(&PROVIDER),
        dest(),
        &k1::provider_eligibility_init(&root(), &PROVIDER),
    );
    c.seq_no = 6200;
    c
}
fn with_observation(mut c: Call, obs: Observation) -> Call {
    let metadata = common::event_fields(&[("observation", EventValue::Data(obs.body()))]);
    c.body[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
    c.body.extend_from_slice(&metadata);
    c
}
fn actual_init() -> Call {
    with_observation(canonical(), mk(1, ACTION_ADMIT))
}
fn event(out: &MessageOutput, ordinal: u64, admitted: bool) {
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    let [e] = out.event_intents.as_slice() else {
        panic!("one binary transition event")
    };
    assert_eq!(e.kind, EventKind::Internal);
    assert_eq!(e.event_class, provider_admission::EVENT_CLASS);
    assert_eq!(e.event_name, provider_admission::EVENT_NAME);
    assert_eq!(e.topics, vec![dest().0.to_vec()]);
    let fields = decode_event_fields(&e.fields_binary).unwrap();
    let [EventField {
        name,
        value: EventValue::Data(bytes),
    }] = fields.as_slice()
    else {
        panic!("admission field")
    };
    assert_eq!(name, provider_admission::FIELD_NAME);
    assert_eq!(bytes.len(), 41);
    assert_eq!(
        Admission::from_bytes(bytes).unwrap(),
        Admission {
            provider: PROVIDER,
            revision: ordinal,
            admitted
        }
    );
    assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
}
fn refused(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code);
    assert!(
        out.state_update.is_none()
            && out.event_intents.is_empty()
            && out.outbound_intents.is_empty()
            && out.callback_intents.is_empty()
    );
}
fn no_event(out: &MessageOutput) {
    assert_eq!(out.status_code, 0);
    assert!(
        out.event_intents.is_empty()
            && out.outbound_intents.is_empty()
            && out.callback_intents.is_empty()
    );
}
fn init() -> Vec<u8> {
    let out = testing::init::<ProviderEligibility>(actual_init());
    event(&out, 1, true);
    let s = testing::state(&out);
    let state = State::decode(&s).unwrap();
    assert_eq!(state.last_time, 1000);
    assert_eq!(state.last_block, 6200);
    assert_eq!(state.count, 1);
    assert_eq!(state.governance_revision, 1);
    assert_eq!(s.len(), HEADER_BYTES + ROW_BYTES);
    s
}
fn update(obs: Observation, arrival: u32, time: u32) -> Call {
    let mut c = Call::new(
        avm(dest()),
        Caller::Internal(avm(root())),
        APPLY,
        obs.body(),
        time,
    );
    c.seq_no = arrival;
    c.mode = StateOutputMode::DataPatchList;
    c
}
#[test]
fn actual_publication_clock_and_ordered_status_only() {
    let mut st = init();
    let mut vectors = String::new();
    for (name, obs, block, time, ordinal) in [
        ("admit-no-event", mk(2, ACTION_ADMIT), 6202, 1002, None),
        (
            "remove-actual-time",
            mk(3, ACTION_REMOVE),
            6203,
            1010,
            Some((2, false)),
        ),
        ("remove-no-event", mk(4, ACTION_REMOVE), 6204, 1011, None),
        (
            "readmit-even-same-time",
            mk(5, ACTION_ADMIT),
            6205,
            1010,
            Some((3, true)),
        ),
    ] {
        let c = update(obs, block, time);
        vectors.push_str(&testing::vector::<ProviderEligibility>(name, &st, &c));
        let out = testing::call::<ProviderEligibility>(&st, c.clone());
        if let Some((n, admitted)) = ordinal {
            event(&out, n, admitted);
        } else {
            no_event(&out)
        }
        let mut full = c;
        full.mode = StateOutputMode::FullReplace;
        let full = testing::call::<ProviderEligibility>(&st, full);
        let next = testing::applied(&st, &out);
        assert_eq!(next, testing::state(&full));
        let s = State::decode(&next).unwrap();
        assert_eq!(s.governance_revision, obs.revision);
        if let Some((n, _)) = ordinal {
            assert_eq!(s.last_time, time);
            assert_eq!(s.last_block, block);
            assert_eq!(u64::from(s.count), n)
        }
        st = next;
    }
    assert_eq!(st.len(), HEADER_BYTES + 3 * ROW_BYTES);
    let rows = &st[HEADER_BYTES..];
    let stamps: Vec<_> = rows
        .as_chunks::<8>()
        .0
        .iter()
        .map(|r| {
            (
                u32::from_le_bytes(r[..4].try_into().unwrap()),
                u32::from_le_bytes(r[4..].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(stamps, vec![(6200, 1000), (6203, 1010), (6205, 1010)]);
    let c = update(mk(6, ACTION_REMOVE), 6206, 1009);
    refused(
        &testing::call::<ProviderEligibility>(&st, c.clone()),
        status::MALFORMED,
    );
    vectors.push_str(&testing::vector::<ProviderEligibility>(
        "backward-native-clock",
        &st,
        &c,
    ));
    let c = update(mk(7, ACTION_REMOVE), 6206, 1011);
    refused(
        &testing::call::<ProviderEligibility>(&st, c.clone()),
        status::MALFORMED,
    );
    vectors.push_str(&testing::vector::<ProviderEligibility>(
        "wrong-root-revision",
        &st,
        &c,
    ));
    let mut c = update(mk(6, ACTION_REMOVE), 6206, 1011);
    c.from = Caller::Internal(avm(Address::new(root().dapp_id(), [6; 32])));
    refused(
        &testing::call::<ProviderEligibility>(&st, c.clone()),
        status::UNAUTHORIZED,
    );
    vectors.push_str(&testing::vector::<ProviderEligibility>(
        "foreign-root",
        &st,
        &c,
    ));
    let c = update(mk(6, 0), 6206, 1011);
    refused(
        &testing::call::<ProviderEligibility>(&st, c.clone()),
        status::MALFORMED,
    );
    vectors.push_str(&testing::vector::<ProviderEligibility>(
        "invalid-witness-action",
        &st,
        &c,
    ));
    let mut c = update(mk(6, ACTION_REMOVE), 6206, 1011);
    // Reject any obsolete trailing epoch/time/coverage payload rather than silently accepting it.
    let mut old = c.body[4..].to_vec();
    old.extend_from_slice(&[0; 21]);
    c.body = k1::abi_bytes(&old);
    refused(
        &testing::call::<ProviderEligibility>(&st, c.clone()),
        status::MALFORMED,
    );
    vectors.push_str(&testing::vector::<ProviderEligibility>(
        "obsolete-wire-refused",
        &st,
        &c,
    ));
    if let Some(path) = std::env::var_os("PROVIDER_ADMISSION_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}
#[test]
fn canonical_init_and_inert_publication() {
    let _ = init();
    refused(
        &testing::init::<ProviderEligibility>(canonical()),
        status::MALFORMED,
    );
    let mut c = canonical();
    c.from = Caller::Internal(avm(Address::new(root().dapp_id(), [6; 32])));
    refused(
        &testing::init::<ProviderEligibility>(with_observation(c, mk(1, ACTION_ADMIT))),
        status::UNAUTHORIZED,
    );
    refused(
        &testing::init::<ProviderEligibility>(with_observation(canonical(), mk(2, ACTION_ADMIT))),
        status::MALFORMED,
    );
    let owner = [3; 32];
    let c = deploy(
        Caller::External(owner),
        owner,
        PUBLICATION_SALT,
        Address::new([1; 32], [1; 32]),
        &[],
    );
    let out = testing::init::<ProviderEligibility>(c);
    no_event(&out);
    assert_eq!(testing::state(&out), PUBLICATION);
    refused(
        &testing::call::<ProviderEligibility>(PUBLICATION, update(mk(1, 0), 6200, 1000)),
        status::UNAUTHORIZED,
    );
}
#[test]
fn init_sdk_vectors() {
    let Some(path) = std::env::var_os("PROVIDER_ADMISSION_INIT_VECTORS") else {
        return;
    };
    let mut vectors = String::new();
    for (name, c) in [
        ("canonical-init", actual_init()),
        ("missing-metadata", canonical()),
        (
            "wrong-revision",
            with_observation(canonical(), mk(2, ACTION_ADMIT)),
        ),
    ] {
        let mut raw = testing::raw_input(&[], &c);
        let message_start = raw.len() - 4 - 176 - c.body.len();
        raw[message_start + 1] |= 2;
        let out = ProviderEligibility::init(decode_message_input(&raw).unwrap());
        let encoded = encode_message_output(&out).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        vectors+=&format!("{{\"name\":\"{name}\",\"entrypoint\":\"init\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":2000000,\"output_cap\":1048576,\"direct\":true}}\n",hex(&raw),hex(&encoded));
    }
    std::fs::write(path, vectors).unwrap();
}

#[test]
fn actual_transition_ring_does_not_expire_or_advance_on_noops() {
    use tee_market_api::provider_admission::{AdmissionError, AdmissionHistory, ObservedAdmission};
    let mut raw = init();
    let mut observed = vec![ObservedAdmission {
        admission: Admission {
            provider: PROVIDER,
            revision: 1,
            admitted: true,
        },
        time: 1000,
    }];
    let mut vectors = String::new();
    let mut gov = 1;
    for ordinal in 2..=9u64 {
        let current = State::decode(&raw).unwrap();
        let action = if current.admitted() {
            ACTION_ADMIT
        } else {
            ACTION_REMOVE
        };
        gov += 1;
        let time = 1000 + ordinal as u32 * 100;
        let noop = update(mk(gov, action), 6200 + gov as u32, time - 1);
        let out = testing::call::<ProviderEligibility>(&raw, noop);
        no_event(&out);
        let next = testing::applied(&raw, &out);
        assert_eq!(&next[HEADER_BYTES..], &raw[HEADER_BYTES..]);
        raw = next;
        gov += 1;
        let flip = update(
            mk(
                gov,
                if action == ACTION_ADMIT {
                    ACTION_REMOVE
                } else {
                    ACTION_ADMIT
                },
            ),
            6200 + gov as u32,
            time,
        );
        let out = testing::call::<ProviderEligibility>(&raw, flip);
        event(&out, ordinal, ordinal % 2 == 1);
        let fields = decode_event_fields(&out.event_intents[0].fields_binary).unwrap();
        let EventValue::Data(bytes) = &fields[0].value else {
            panic!("admission field")
        };
        observed.push(ObservedAdmission {
            admission: Admission::from_bytes(bytes).unwrap(),
            time,
        });
        raw = testing::applied(&raw, &out);
    }
    let now = 1000 + 31 * 86400;
    gov += 1;
    let c = update(mk(gov, ACTION_ADMIT), 6200 + gov as u32, now);
    vectors.push_str(&testing::vector::<ProviderEligibility>(
        "actual-ring-month-old-noop",
        &raw,
        &c,
    ));
    let out = testing::call::<ProviderEligibility>(&raw, c);
    no_event(&out);
    let next = testing::applied(&raw, &out);
    assert_eq!(&next[HEADER_BYTES..], &raw[HEADER_BYTES..]);
    let s = State::decode(&next).unwrap();
    assert_eq!(
        (s.count, s.governance_revision, s.last_time),
        (9, gov, 1900)
    );
    let h =
        AdmissionHistory::new(PROVIDER, &observed[observed.len() - 5..], u64::from(now)).unwrap();
    assert_eq!(h.latest_revision(), 9);
    assert!(h.latest_admitted());
    assert_eq!(
        h.covers_interval(u64::from(now) - 60, u64::from(now)),
        Ok(true)
    );
    assert_eq!(
        h.covers_interval(1200, 1300),
        Err(AdmissionError::InsufficientHistory)
    );
    assert_eq!(h.covers_interval(1500, 1600), Ok(true));
    assert_eq!(h.covers_interval(1600, 1700), Ok(false));
    if let Some(path) = std::env::var_os("PROVIDER_RING_REGRESSION_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn lawful_history_at_physical_capacity_appends_last_row_and_refuses_next() {
    // Same exact constructor and ordered durable history representation as
    // actual transition handling; no large repeated full-state executions.
    let mut state = init();
    let capacity = ((common::MAX_STATE_BYTES - HEADER_BYTES) / ROW_BYTES) as u32;
    let count = capacity - 1;
    state[MUTABLE_OFFSET..MUTABLE_OFFSET + 8].copy_from_slice(&u64::from(count).to_le_bytes());
    state[MUTABLE_OFFSET + 8..HEADER_BYTES].copy_from_slice(&count.to_le_bytes());
    for ordinal in 2..=count {
        state.extend_from_slice(&(6199 + ordinal).to_le_bytes());
        state.extend_from_slice(&(999 + ordinal).to_le_bytes());
    }
    assert_eq!(state.len() + ROW_BYTES, common::MAX_STATE_BYTES);
    assert!(State::decode(&state).unwrap().admitted());
    let last = update(
        mk(u64::from(capacity), ACTION_REMOVE),
        6199 + capacity,
        999 + capacity,
    );
    let out = testing::call::<ProviderEligibility>(&state, last.clone());
    event(&out, u64::from(capacity), false);
    let Some(StateUpdate::DataPatchList(patches)) = &out.state_update else {
        panic!("two exact native patches")
    };
    assert_eq!(patches.len(), 2);
    assert_eq!(
        (
            patches[0].offset,
            patches[0].old_len,
            patches[0].new_bytes.len()
        ),
        (MUTABLE_OFFSET as u32, 12, 12)
    );
    assert_eq!(
        (
            patches[1].offset,
            patches[1].old_len,
            patches[1].new_bytes.len()
        ),
        (state.len() as u32, 0, ROW_BYTES)
    );
    let full = testing::applied(&state, &out);
    assert_eq!(full.len(), common::MAX_STATE_BYTES);
    assert_eq!(&full[..MUTABLE_OFFSET], &state[..MUTABLE_OFFSET]);
    assert_eq!(&full[HEADER_BYTES..state.len()], &state[HEADER_BYTES..]);
    let s = State::decode(&full).unwrap();
    assert_eq!(s.count, capacity);
    assert_eq!(s.governance_revision, u64::from(capacity));
    assert!(!s.admitted());
    let next = update(
        mk(u64::from(capacity) + 1, ACTION_ADMIT),
        6200 + capacity,
        1000 + capacity,
    );
    refused(
        &testing::call::<ProviderEligibility>(&full, next.clone()),
        status::FULL,
    );
    let noop = update(
        mk(u64::from(capacity) + 1, ACTION_REMOVE),
        6200 + capacity,
        1000 + capacity,
    );
    let out = testing::call::<ProviderEligibility>(&full, noop.clone());
    no_event(&out);
    let changed = testing::applied(&full, &out);
    assert_eq!(&changed[HEADER_BYTES..], &full[HEADER_BYTES..]);
    assert_eq!(
        State::decode(&changed).unwrap().governance_revision,
        u64::from(capacity) + 1
    );
    if let Some(path) = std::env::var_os("PROVIDER_CAPACITY_REGRESSION_VECTORS") {
        let mut vectors =
            testing::vector::<ProviderEligibility>("capacity-last-row", &state, &last);
        vectors.push_str(&testing::vector::<ProviderEligibility>(
            "capacity-next-refused",
            &full,
            &next,
        ));
        vectors.push_str(&testing::vector::<ProviderEligibility>(
            "capacity-full-noop",
            &full,
            &noop,
        ));
        std::fs::write(path, vectors).unwrap();
    }
}

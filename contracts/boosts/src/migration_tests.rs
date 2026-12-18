use super::{migration::Phase, *};
use common::{
    avm,
    testing::{self, Call},
};
use ed25519_dalek::{Signer, SigningKey};
use mining_root::{MiningRoot, State as RootState};
use tee_market_api::{
    blake3, k1,
    migration::{BoostsMigrationData, SignedBoostsMigration, TvmAccount},
    RewardConfig, RootStart, Shared, BOOST_PUBLIC_KEY_EVENT_CLASS,
};

const OWNER: [u8; 32] = [7; 32];
const SHELL: u128 = 5_000_000_000;
const STAKE: u128 = tee_market_api::MIN_BALLOT;
const NOW: u32 = 12_345;

struct Market {
    shared: Shared,
    root: Address,
    root_state: Vec<u8>,
    wallet: Address,
    boosts: Address,
}

impl Market {
    fn new() -> Self {
        let ids = testing::ids();
        let start = RootStart {
            reward: RewardConfig::genesis(NOW),
            locked_nackl: 0,
        };
        let shared = k1::root_shared(&testing::DAPP, &ids, Some(&start));
        let root = k1::mining_root(&shared);
        let root_state = testing::state(&testing::init::<MiningRoot>(Call::new(
            avm(root),
            Caller::Internal(testing::multisig()),
            0,
            testing::envelope(
                ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::root_init(&shared, Some(&start)),
            ),
            NOW,
        )));
        let wallet = k1::wallet(&shared, &OWNER);
        let boosts = k1::boosts(&shared, &wallet);
        Self {
            shared,
            root,
            root_state,
            wallet,
            boosts,
        }
    }

    fn setter(&self, from: Caller, selector: u64, key: [u8; 32]) -> Call {
        Call::new(avm(self.root), from, selector, key.to_body(), NOW)
    }

    fn key_event(&self, seed: u8, method: u64) -> EventIntent {
        let out = testing::call::<MiningRoot>(
            &self.root_state,
            self.setter(Caller::Internal(testing::multisig()), method, key(seed)),
        );
        assert_eq!(out.status_code, 0, "{out:?}");
        let [event] = out.event_intents.as_slice() else {
            panic!("{out:?}")
        };
        assert_eq!(event.kind, EventKind::Internal);
        assert_eq!(event.event_class, BOOST_PUBLIC_KEY_EVENT_CLASS);
        event.clone()
    }

    fn init_call(&self, method: u64) -> Call {
        Call::new(
            avm(self.boosts),
            Caller::Internal(avm(self.wallet)),
            method,
            testing::envelope(
                self.shared.ids.packages.boosts,
                self.wallet.account_id(),
                &k1::boosts_salt(),
                &k1::boosts_init(&self.shared),
            ),
            NOW,
        )
    }

    fn input_with_key_read(
        state: &[u8],
        call: &Call,
        deploy: bool,
        source: Option<Address>,
        events: &[EventIntent],
    ) -> Vec<u8> {
        let mut raw = testing::raw_input(state, call);
        let length_at = 260 + 2 + 20 * call.balance.len() + 4 + state.len();
        let message_at = length_at + 4;
        if deploy {
            raw[message_at + 1] |= 2;
        }
        if let Some(source) = source {
            let mut query = vec![1, 0, 0, 0];
            source.encode(&mut query);
            BOOST_PUBLIC_KEY_EVENT_CLASS.encode(&mut query);
            let len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
            raw[length_at..message_at].copy_from_slice(&(len + query.len() as u32).to_le_bytes());
            raw[message_at + 1] |= 8;
            raw.splice(message_at + 176..message_at + 176, query);
            let mut result = vec![1, 0, 0, 0, 0, 0];
            (events.len() as u16).encode(&mut result);
            for event in events {
                result.extend_from_slice(&[0; 48]);
                event.event_class.encode(&mut result);
                (event.event_name.len() as u16).encode(&mut result);
                (event.topics.len() as u16).encode(&mut result);
                (event.fields_binary.len() as u32).encode(&mut result);
                result.extend_from_slice(event.event_name.as_bytes());
                for topic in &event.topics {
                    (topic.len() as u16).encode(&mut result);
                    result.extend_from_slice(topic);
                }
                result.extend_from_slice(&event.fields_binary);
            }
            raw.truncate(raw.len() - 4);
            (result.len() as u32).encode(&mut raw);
            raw.extend_from_slice(&result);
        }
        raw
    }

    fn init_input(&self, source: Option<Address>, events: &[EventIntent]) -> Vec<u8> {
        Self::input_with_key_read(
            &[],
            &self.init_call(method::INIT_WITH_MIGRATION),
            true,
            source,
            events,
        )
    }

    fn init(&self, source: Option<Address>, events: &[EventIntent]) -> MessageOutput {
        let raw = self.init_input(source, events);
        let out = Boosts::init(decode_message_input(&raw).unwrap());
        encode_message_output(&out).unwrap();
        out
    }

    fn fresh(&self) -> Vec<u8> {
        testing::state(&self.init(
            Some(self.root),
            &[self.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)],
        ))
    }

    fn record(&self, seed: u8, required_nackl: u128) -> SignedBoostsMigration {
        let account = |id| TvmAccount {
            workchain: -1,
            account_id: [id; 32],
        };
        let mut record = SignedBoostsMigration {
            wallet_key: OWNER,
            wallet_package_id: self.shared.ids.packages.wallet,
            wallet_init_hash: blake3::hash(&k1::shared_init(&self.shared)),
            data: BoostsMigrationData {
                source_network: [1; 32],
                multifactor: account(2),
                popit_game: account(3),
                tvm_boost: account(4),
                source_state: [5; 32],
                database_revision: [6; 32],
                bridge_reference: [0; 32],
                level: 23,
                boost_count: 81,
                required_nackl,
            },
            signature: [0; 64],
        };
        record.signature = sign(
            seed,
            &record.signing_bytes(self.root, self.wallet, self.boosts),
        );
        record
    }

    fn command(
        &self,
        from: Address,
        method: u64,
        body: Vec<u8>,
        funded: u128,
        balance: u128,
    ) -> Call {
        let mut call = Call::new(
            avm(self.boosts),
            Caller::Internal(avm(from)),
            method,
            body,
            NOW + 100,
        );
        if funded != 0 {
            call.value.push((NACKL_CURRENCY_ID, funded));
        }
        if balance != 0 {
            call.balance.push((NACKL_CURRENCY_ID, balance));
        }
        call.balance.push((SHELL_CURRENCY_ID, SHELL));
        call
    }

    fn check_key(
        &self,
        state: &[u8],
        from: Address,
        source: Option<Address>,
        events: &[EventIntent],
    ) -> MessageOutput {
        let call = self.command(
            from,
            method::BOOSTS_MIGRATION_CHECK_KEY,
            common::abi_bytes(&[]),
            0,
            0,
        );
        let raw = Self::input_with_key_read(state, &call, false, source, events);
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        encode_message_output(&out).unwrap();
        out
    }

    fn set(&self, state: &[u8], record: &SignedBoostsMigration, held: u128) -> MessageOutput {
        testing::call::<Boosts>(
            state,
            self.command(
                testing::a(51),
                method::BOOSTS_MIGRATION_SET,
                record.to_body(),
                0,
                held,
            ),
        )
    }

    fn fund(&self, state: &[u8], new: u128, held: u128) -> MessageOutput {
        testing::call::<Boosts>(
            state,
            self.command(
                self.wallet,
                method::BOOSTS_MIGRATION_FUND,
                common::abi_bytes(&[]),
                new,
                held,
            ),
        )
    }

    fn withdraw(&self, state: &[u8], held: u128) -> MessageOutput {
        testing::call::<Boosts>(
            state,
            self.command(
                self.wallet,
                method::BOOSTS_WITHDRAW,
                OWNER.to_body(),
                0,
                held,
            ),
        )
    }

    fn transition(&self, state: &[u8], effect: &OutboundIntent, from: Address) -> MessageOutput {
        let mut call = Call::new(
            effect.destination,
            Caller::Internal(avm(from)),
            effect.method_id,
            effect.body.clone(),
            NOW + 100,
        );
        call.value = effect
            .extra
            .iter()
            .map(|c| (c.currency_id, c.amount))
            .collect();
        call.balance = vec![(SHELL_CURRENCY_ID, SHELL)];
        let input = testing::raw_input(state, &call);
        let (output, minted) =
            MiningRoot::process_mint_message(decode_message_input(&input).unwrap());
        assert!(minted.is_empty(), "migration uses native custody");
        output
    }
}

fn sign(seed: u8, message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(&[seed; 32]).sign(message).to_bytes()
}

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn refused(out: MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(
        out.state_update.is_none()
            && out.event_intents.is_empty()
            && out.outbound_intents.is_empty()
    );
}

fn emitted(out: &MessageOutput, method: u64) -> &OutboundIntent {
    out.outbound_intents
        .iter()
        .find(|i| i.method_id == method)
        .unwrap()
}

fn migration_event(
    output: &MessageOutput,
    boosts: Address,
    name: &str,
    fields: &[(&str, EventValue)],
) {
    let mut matching = output
        .event_intents
        .iter()
        .filter(|event| event.event_name == name);
    let event = matching.next().expect(name);
    assert!(matching.next().is_none());
    assert_eq!(event.kind, EventKind::External);
    assert_eq!(event.topics, [boosts.0.to_vec()]);
    assert_eq!(event.fields_binary, common::event_fields(fields));
}

#[test]
fn root_authority_and_latest_snapshot_are_required_and_rotation_does_not_change_the_captured_key() {
    let m = Market::new();
    for (from, key, status) in [
        (
            Caller::Internal(testing::multisig()),
            [0; 32],
            status::MALFORMED,
        ),
        (
            Caller::External(m.shared.gosh),
            key(1),
            status::UNAUTHORIZED,
        ),
        (
            Caller::Internal(avm(Address::new([2; 32], m.shared.gosh))),
            key(1),
            status::UNAUTHORIZED,
        ),
    ] {
        refused(
            testing::call::<MiningRoot>(
                &m.root_state,
                m.setter(from, method::ROOT_SET_BOOST_PUBLIC_KEY, key),
            ),
            status,
        );
    }
    let first = m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY);
    let latest = m.key_event(2, method::SET_BOOST_PUBLIC_KEY);
    let initial = testing::state(&m.init(Some(m.root), &[first.clone(), latest.clone()]));
    assert_eq!(tests::state(&initial).migration.unwrap().key, Some(key(2)));
    refused(m.set(&initial, &m.record(1, 0), 0), status::UNAUTHORIZED);
    let _next = m.key_event(3, method::ROOT_SET_BOOST_PUBLIC_KEY);
    refused(m.set(&initial, &m.record(3, 0), 0), status::UNAUTHORIZED);
    assert_eq!(m.set(&initial, &m.record(2, 0), 0).status_code, 0);
    let mut wrong_class = latest.clone();
    wrong_class.event_class ^= 1;
    let mut wrong_name = latest.clone();
    wrong_name.event_name = "tee.mining_root.boosts_codes".into();
    let mut wrong_topic = latest.clone();
    wrong_topic.topics[0][31] ^= 1;
    let mut wrong_key = latest;
    wrong_key.fields_binary =
        common::event_fields(&[("public_key", EventValue::Data(vec![0; 32]))]);
    for (source, events) in [
        (None, vec![]),
        (Some(m.root), vec![]),
        (Some(testing::a(51)), vec![first.clone()]),
        (Some(m.root), vec![first, wrong_name]),
        (Some(m.root), vec![wrong_class]),
        (Some(m.root), vec![wrong_topic]),
        (Some(m.root), vec![wrong_key]),
    ] {
        let state = testing::state(&m.init(source, &events));
        let migration = tests::state(&state).migration.unwrap();
        assert_eq!((migration.phase, migration.key), (Phase::AwaitingKey, None));
    }
}

#[test]
fn migration_waits_for_the_root_key_and_activates_only_with_a_signed_record_and_funds() {
    let m = Market::new();
    let initial = testing::state(&m.init(None, &[]));
    let record = m.record(1, STAKE);
    refused(m.set(&initial, &record, 0), status::NOT_READY);

    let deposit = STAKE / 2;
    let funded = testing::state(&m.fund(&initial, deposit, deposit));
    let migration = tests::state(&funded).migration.unwrap();
    assert_eq!((migration.phase, migration.key), (Phase::AwaitingKey, None));
    refused(m.withdraw(&funded, deposit), status::NOT_READY);
    assert_eq!(
        testing::state(&m.check_key(&funded, m.wallet, Some(m.root), &[])),
        funded
    );

    let published = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    refused(
        m.check_key(&funded, testing::a(51), Some(m.root), &published),
        status::UNAUTHORIZED,
    );
    let ready = testing::state(&m.check_key(&funded, m.wallet, Some(m.root), &published));
    let migration = tests::state(&ready).migration.unwrap();
    assert_eq!(
        (migration.phase, migration.key),
        (Phase::AwaitingData, Some(key(1)))
    );
    let rotated = [m.key_event(2, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    assert_eq!(
        testing::state(&m.check_key(&ready, m.wallet, Some(m.root), &rotated)),
        ready
    );
    refused(
        m.set(&ready, &m.record(2, STAKE), deposit),
        status::UNAUTHORIZED,
    );

    let pending = m.set(&ready, &record, deposit);
    assert!(pending.outbound_intents.is_empty());
    migration_event(
        &pending,
        m.boosts,
        tee_market_api::event::BOOSTS_MIGRATION_PENDING,
        &[
            ("has_record", EventValue::U64(1)),
            ("held", EventValue::U128(deposit)),
            ("required", EventValue::U128(STAKE)),
        ],
    );
    let pending = testing::state(&pending);
    let migration = tests::state(&pending).migration.unwrap();
    assert_eq!(migration.key, Some(key(1)));
    assert_eq!(migration.phase, Phase::Pending(record.data.clone()));

    let checked = m.check_key(&pending, m.wallet, Some(m.root), &rotated);
    assert_eq!(checked.status_code, 0);
    assert!(checked.outbound_intents.is_empty() && checked.event_intents.is_empty());
    assert_eq!(testing::applied(&pending, &checked), pending);
    let active = m.fund(&pending, STAKE - deposit, STAKE);
    migration_event(
        &active,
        m.boosts,
        tee_market_api::event::BOOSTS_MIGRATION_ACTIVATED,
        &[
            ("boost_count", EventValue::U128(81)),
            ("held", EventValue::U128(STAKE)),
            ("level", EventValue::U64(23)),
            ("required", EventValue::U128(STAKE)),
        ],
    );
    assert_eq!(
        addr(emitted(&active, method::ROOT_LEVEL_TRANSITION).destination),
        m.root
    );
    let active = testing::state(&active);
    let state = tests::state(&active);
    assert!(matches!(state.migration.unwrap().phase, Phase::Active(_)));
    assert_eq!(state.locked, STAKE);
    refused(
        m.check_key(&active, m.wallet, Some(m.root), &rotated),
        status::NOT_READY,
    );

    let cancel = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_CANCEL,
        common::abi_bytes(&[]),
        0,
        deposit,
    );
    let cancelled = testing::state(&testing::call::<Boosts>(&funded, cancel));
    let migration = tests::state(&cancelled).migration.unwrap();
    assert_eq!((migration.phase, migration.key), (Phase::Cancelled, None));
    let ordinary = testing::state(&testing::init::<Boosts>(m.init_call(0)));
    for state in [&cancelled, &ordinary] {
        refused(
            m.check_key(state, m.wallet, Some(m.root), &published),
            status::NOT_READY,
        );
    }
}

#[test]
fn signatures_bind_source_values_and_destination_preimage() {
    let m = Market::new();
    let raw = m.fresh();
    let record = m.record(1, STAKE);
    let mut changed = record.clone();
    changed.data.boost_count += 1;
    refused(m.set(&raw, &changed, 0), status::UNAUTHORIZED);
    changed.data.level = MAX_LEVEL + 1;
    refused(m.set(&raw, &changed, 0), status::MALFORMED);
    for (root, wallet, boosts) in [
        (testing::a(52), m.wallet, m.boosts),
        (m.root, testing::a(52), m.boosts),
        (m.root, m.wallet, testing::a(52)),
    ] {
        let mut wrong = record.clone();
        wrong.signature = sign(1, &wrong.signing_bytes(root, wallet, boosts));
        refused(m.set(&raw, &wrong, 0), status::UNAUTHORIZED);
    }
    let mut wrong = record;
    wrong.wallet_key = [8; 32];
    wrong.signature = sign(1, &wrong.signing_bytes(m.root, m.wallet, m.boosts));
    refused(m.set(&raw, &wrong, 0), status::UNAUTHORIZED);
}

#[test]
fn partial_then_exact_funding_activates_once_and_updates_root() {
    let m = Market::new();
    let initial = m.fresh();
    let first = m.fund(&initial, STAKE / 2, STAKE / 2);
    assert!(first.outbound_intents.is_empty());
    migration_event(
        &first,
        m.boosts,
        tee_market_api::event::BOOSTS_MIGRATION_PENDING,
        &[
            ("has_record", EventValue::U64(0)),
            ("held", EventValue::U128(STAKE / 2)),
            ("required", EventValue::U128(0)),
        ],
    );
    let first = testing::state(&first);
    assert!(matches!(
        tests::state(&first).migration.unwrap().phase,
        Phase::AwaitingData
    ));
    let signed = m.record(1, STAKE);
    let pending = testing::state(&m.set(&first, &signed, STAKE / 2));
    let state = tests::state(&pending);
    assert_eq!((state.level, state.balance, state.locked), (0, 0, 0));
    assert!(matches!(state.migration.unwrap().phase, Phase::Pending(_)));
    refused(m.set(&pending, &signed, STAKE / 2), status::NOT_READY);
    refused(m.withdraw(&pending, STAKE / 2), status::NOT_READY);
    for (from, method) in [
        (m.wallet, method::BOOSTS_GET_REWARD),
        (m.wallet, method::BOOSTS_PAID),
        (m.wallet, method::BOOSTS_BUY),
        (m.wallet, method::BOOSTS_VOTE),
        (m.wallet, method::BOOSTS_PROPOSE),
        (m.wallet, method::BOOSTS_VOTE_RECLAIM),
        (m.root, method::BOOSTS_IDLE_CREDIT),
        (m.root, method::BOOSTS_NACKL),
    ] {
        let call = m.command(from, method, common::abi_bytes(&[]), 0, STAKE / 2);
        refused(testing::call::<Boosts>(&pending, call), status::NOT_READY);
    }
    let counts = BoostsCounts {
        offers: 2,
        deals: 0,
        earned_from: 10,
        earned_to: 200,
        endpoint: [3; 32],
        wallet_key: OWNER,
    };
    let count = m.command(
        m.wallet,
        method::BOOSTS_COUNTS,
        counts.to_body(),
        0,
        STAKE / 2,
    );
    let counted = testing::call::<Boosts>(&pending, count);
    assert!(counted.outbound_intents.is_empty());
    let pending = testing::state(&counted);
    assert_eq!(tests::state(&pending).offers, 2);
    assert!(!tests::state(&pending).accruing());
    let activate = m.fund(&pending, STAKE / 2, STAKE);
    let active = testing::state(&activate);
    let installed = tests::state(&active);
    assert_eq!(
        (installed.level, installed.balance, installed.locked),
        (23, 81, STAKE)
    );
    assert_eq!(installed.credited_through, u64::from(NOW + 100));
    assert!(matches!(
        installed.migration.unwrap().phase,
        Phase::Active(_)
    ));
    assert_eq!(activate.outbound_intents.len(), 1);
    let effect = emitted(&activate, method::ROOT_LEVEL_TRANSITION);
    let update = LevelUpdate::from_body(&effect.body).unwrap();
    assert_eq!(update.imported, STAKE);
    assert!(update.join);
    refused(
        m.transition(&m.root_state, effect, m.wallet),
        status::UNAUTHORIZED,
    );
    let root = RootState::from_bytes(&testing::state(&m.transition(
        &m.root_state,
        effect,
        m.boosts,
    )))
    .unwrap();
    assert_eq!((root.total_locked, root.levels[23]), (STAKE, 1));
    refused(m.set(&active, &signed, STAKE), status::NOT_READY);
    refused(m.fund(&active, 1, STAKE + 1), status::NOT_READY);
}

#[test]
fn zero_requirement_surplus_vote_limit_and_whole_withdrawal() {
    let m = Market::new();
    let initial = m.fresh();
    let zero = m.set(&initial, &m.record(1, 0), 0);
    assert_eq!(tests::state(&testing::state(&zero)).level, 23);
    let pending = testing::state(&m.set(&initial, &m.record(1, STAKE), 0));
    let activate = m.fund(&pending, 2 * STAKE, 2 * STAKE);
    let active = testing::state(&activate);
    let root = testing::state(&m.transition(
        &m.root_state,
        emitted(&activate, method::ROOT_LEVEL_TRANSITION),
        m.boosts,
    ));
    let vote = tee_market_api::BoostsVote {
        id: 1,
        proposal: testing::a(54),
        choice: CHOICE_YES,
        amount: 2 * STAKE,
        wallet_key: OWNER,
    };
    let call = m.command(m.wallet, method::BOOSTS_VOTE, vote.to_body(), 0, 2 * STAKE);
    refused(testing::call::<Boosts>(&active, call), status::MALFORMED);
    let withdraw = m.withdraw(&active, 2 * STAKE);
    let payout = emitted(&withdraw, method::RECEIVE);
    assert_eq!(addr(payout.destination), m.wallet);
    assert_eq!(payout.extra[0].amount, 2 * STAKE);
    let effect = emitted(&withdraw, method::ROOT_LEVEL_TRANSITION);
    let update = LevelUpdate::from_body(&effect.body).unwrap();
    assert_eq!((update.unlocked, update.imported), (STAKE, 0));
    let root =
        RootState::from_bytes(&testing::state(&m.transition(&root, effect, m.boosts))).unwrap();
    assert_eq!(
        (root.total_locked, root.levels[23], root.levels[0]),
        (0, 0, 1)
    );
    let withdrawn = testing::state(&withdraw);
    let state = tests::state(&withdrawn);
    assert_eq!((state.level, state.balance, state.locked), (0, 81, 0));
    refused(m.set(&withdrawn, &m.record(1, 0), 0), status::NOT_READY);
}

#[test]
fn pending_shell_and_cancellation_recover_only_actual_custody() {
    let m = Market::new();
    let initial = m.fresh();
    let signed = m.record(1, STAKE);
    let pending = testing::state(&m.set(&initial, &signed, 0));
    let pending = testing::state(&m.fund(&pending, STAKE / 2, STAKE / 2));
    let receive = |nackl| {
        m.command(
            m.wallet,
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            nackl,
            STAKE / 2,
        )
    };
    assert_eq!(testing::call::<Boosts>(&pending, receive(0)).status_code, 0);
    refused(
        testing::call::<Boosts>(&pending, receive(1)),
        status::MALFORMED,
    );
    for (method, amount) in [
        (method::BOOSTS_MIGRATION_CANCEL, 0),
        (method::BOOSTS_MIGRATION_FUND, 1),
    ] {
        let call = m.command(
            testing::a(52),
            method,
            common::abi_bytes(&[]),
            amount,
            STAKE / 2,
        );
        refused(
            testing::call::<Boosts>(&pending, call),
            status::UNAUTHORIZED,
        );
    }
    let cancel = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_CANCEL,
        common::abi_bytes(&[]),
        0,
        STAKE / 2,
    );
    let out = testing::call::<Boosts>(&pending, cancel);
    assert!(out.outbound_intents.is_empty());
    migration_event(
        &out,
        m.boosts,
        tee_market_api::event::BOOSTS_MIGRATION_CANCELLED,
        &[("held", EventValue::U128(STAKE / 2))],
    );
    let cancelled = testing::state(&out);
    let state = tests::state(&cancelled);
    assert!(matches!(state.migration.unwrap().phase, Phase::Cancelled));
    assert_eq!((state.level, state.balance, state.locked), (0, 0, 0));
    let withdraw = m.withdraw(&cancelled, STAKE / 2);
    assert_eq!(
        emitted(&withdraw, method::RECEIVE).extra[0].amount,
        STAKE / 2
    );
    let update =
        LevelUpdate::from_body(&emitted(&withdraw, method::ROOT_LEVEL_TRANSITION).body).unwrap();
    assert_eq!((update.unlocked, update.imported), (0, 0));
    refused(m.set(&cancelled, &signed, 0), status::NOT_READY);
    refused(m.fund(&cancelled, 1, 1), status::NOT_READY);
    let ordinary = testing::state(&testing::init::<Boosts>(m.init_call(0)));
    assert!(tests::state(&ordinary).migration.is_none());
    refused(m.set(&ordinary, &signed, 0), status::NOT_READY);
    refused(m.fund(&ordinary, 1, 1), status::NOT_READY);
}

#[test]
fn withdrawal_leaves_migrated_votes_with_the_child_and_return_locks_at_reset_level() {
    let m = Market::new();
    let initial = m.fresh();
    let activate = m.set(&initial, &m.record(1, STAKE), 2 * STAKE);
    let active = testing::state(&activate);
    let root_state = testing::state(&m.transition(
        &m.root_state,
        emitted(&activate, method::ROOT_LEVEL_TRANSITION),
        m.boosts,
    ));
    let id = 1u64;
    let init_hash = [8; 32];
    let package = [9; 32];
    let proposal = Address::new(
        m.root.dapp_id(),
        k1::account_id_from_init_hash(
            &package,
            &m.root.account_id(),
            &id.to_le_bytes(),
            &init_hash,
        ),
    );
    let event = |source: Address, class, name: &str, fields: &[(&str, EventValue)]| {
        (
            source,
            EventIntent {
                input_index: 0,
                kind: EventKind::Internal,
                event_class: class,
                event_name: name.into(),
                topics: vec![source.0.to_vec()],
                fields_binary: common::event_fields(fields),
            },
        )
    };
    let rings = [
        event(
            m.root,
            tee_market_api::ROOT_VOTE_FACTORY_CLASS,
            tee_market_api::event::ROOT_VOTE_FACTORY,
            &[("package", EventValue::Data(package.to_vec()))],
        ),
        event(
            proposal,
            MINING_VOTE_OPENED_EVENT_CLASS,
            tee_market_api::event::MINING_VOTE_OPENED,
            &[
                ("closes_at", EventValue::U64(u64::from(NOW + 1000))),
                ("id", EventValue::U64(id)),
                ("init_hash", EventValue::Data(init_hash.to_vec())),
            ],
        ),
    ];
    let vote = tee_market_api::BoostsVote {
        id,
        proposal,
        choice: CHOICE_YES,
        amount: STAKE,
        wallet_key: OWNER,
    };
    let call = m.command(m.wallet, method::BOOSTS_VOTE, vote.to_body(), 0, 2 * STAKE);
    let in_flight = testing::state(&testing::call_with_events::<Boosts>(&active, call, &rings));
    let result = VoteResult {
        id,
        choice: CHOICE_YES,
        locked: STAKE,
        amount: STAKE,
        accepted: true,
    };
    let call = m.command(
        proposal,
        method::BOOSTS_VOTE_RESULT,
        result.to_body(),
        0,
        STAKE,
    );
    let voted = testing::state(&testing::call::<Boosts>(&in_flight, call));
    assert_eq!(tests::state(&voted).committed(), STAKE);
    let withdrawal = m.withdraw(&voted, STAKE);
    assert_eq!(emitted(&withdrawal, method::RECEIVE).extra[0].amount, STAKE);
    let root_state = testing::state(&m.transition(
        &root_state,
        emitted(&withdrawal, method::ROOT_LEVEL_TRANSITION),
        m.boosts,
    ));
    assert_eq!(
        RootState::from_bytes(&root_state).unwrap().total_locked,
        STAKE
    );
    let withdrawn = testing::state(&withdrawal);
    assert_eq!(tests::state(&withdrawn).committed(), STAKE);
    let reclaim = tee_market_api::BoostsVoteReclaim {
        id,
        wallet_key: OWNER,
    };
    let call = m.command(
        m.wallet,
        method::BOOSTS_VOTE_RECLAIM,
        reclaim.to_body(),
        0,
        0,
    );
    let reclaiming = testing::state(&testing::call::<Boosts>(&withdrawn, call));
    let call = m.command(
        proposal,
        method::BOOSTS_RECLAIM_RESULT,
        result.to_body(),
        STAKE,
        STAKE,
    );
    let returned = testing::state(&testing::call::<Boosts>(&reclaiming, call));
    let state = tests::state(&returned);
    assert_eq!(
        (state.level, state.locked, state.committed()),
        (0, STAKE, 0)
    );
    assert!(matches!(state.migration.unwrap().phase, Phase::Active(_)));
}

#[test]
fn migration_storage_matches_wallet_rent_in_every_phase() {
    let m = Market::new();
    let mut ordinary = tests::state(&m.fresh());
    ordinary.migration = None;
    let ordinary_len = ordinary.to_bytes().len();
    let data = m.record(1, STAKE).data;
    let captured = Some(key(1));
    for (phase, key) in [
        (Phase::AwaitingKey, None),
        (Phase::AwaitingData, captured),
        (Phase::Pending(data.clone()), captured),
        (Phase::Active(data), captured),
        (Phase::Cancelled, captured),
        (Phase::Cancelled, None),
    ] {
        let empty = matches!(
            phase,
            Phase::AwaitingKey | Phase::AwaitingData | Phase::Cancelled
        );
        let mut state = ordinary.clone();
        state.migration = Some(migration::Migration {
            key,
            phase: phase.clone(),
        });
        let mut encoded = state.to_bytes();
        assert_eq!(encoded.len() - ordinary_len, 306);
        assert_eq!(
            (encoded.len() - ordinary_len) as u128,
            tee_market_api::migration::BOOSTS_MIGRATION_RENT_BYTES
        );
        let decoded = BoostsState::from_bytes(&encoded)
            .unwrap()
            .migration
            .unwrap();
        assert_eq!((decoded.phase, decoded.key), (phase, key));
        if empty {
            *encoded.last_mut().unwrap() = 1;
            assert!(BoostsState::from_bytes(&encoded).is_err());
        }
    }
}

#[test]
fn export_migration_wasm_vectors_when_requested() {
    let Some(file) = std::env::var_os("TEE_MIGRATION_SDK_VECTORS") else {
        return;
    };
    let m = Market::new();
    let init = m.init_input(
        Some(m.root),
        &[m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)],
    );
    let out = Boosts::init(decode_message_input(&init).unwrap());
    let state = testing::state(&out);
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut vectors = format!(
        "{{\"name\":\"migration-key-init\",\"entrypoint\":\"init\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}\n",
        hex(&init), hex(&encode_message_output(&out).unwrap()),
    );
    for (name, seed) in [
        ("migration-valid-signed-record", 1),
        ("migration-foreign-signed-record", 2),
    ] {
        let c = m.command(
            testing::a(51),
            method::BOOSTS_MIGRATION_SET,
            m.record(seed, 0).to_body(),
            0,
            0,
        );
        vectors.push_str(&testing::vector::<Boosts>(name, &state, &c));
    }
    std::fs::write(file, vectors).unwrap();
}

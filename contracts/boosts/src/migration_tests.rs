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
    Shared, BOOST_PUBLIC_KEY_EVENT_CLASS,
};

mod pending_phases;

const OWNER: [u8; 32] = [7; 32];
const SHELL: u128 = 100_000_000_000;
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
        let shared = k1::shared(&testing::DAPP, &ids);
        let root = k1::mining_root(&shared);
        let deployed = testing::init::<MiningRoot>(Call::new(
            avm(root),
            Caller::Internal(testing::multisig()),
            0,
            testing::envelope(
                ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::root_init(&shared),
            ),
            NOW,
        ));
        assert_eq!(deployed.status_code, 0);
        // The historical migration/custody fixtures below exercise the
        // legacy state wire; genuine fresh PJ02 is tested separately.
        let root_state = tests::legacy_root_fixture(&testing::state(&deployed)).to_bytes();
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
        let mut call = Call::new(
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
        );
        let metadata = common::event_fields(&[("wallet_key", EventValue::Data(OWNER.to_vec()))]);
        call.body[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
        call.body.extend_from_slice(&metadata);
        call.balance = vec![(SHELL_CURRENCY_ID, SHELL)];
        call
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

    fn initial(&self) -> MessageOutput {
        self.init(
            Some(self.root),
            &[self.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)],
        )
    }

    fn root_join(&self, init: &MessageOutput) -> MessageOutput {
        let effect = emitted(init, method::ROOT_INITIAL_JOIN);
        let mut call = self.command(
            self.boosts,
            method::ROOT_INITIAL_JOIN,
            effect.body.clone(),
            0,
            0,
        );
        call.to = avm(self.root);
        call.value = effect
            .extra
            .iter()
            .map(|c| (c.currency_id, c.amount))
            .collect();
        let out = testing::call::<MiningRoot>(&self.root_state, call);
        assert_eq!(out.status_code, 0);
        out
    }

    fn initial_reply(&self, raw: &[u8], root_join: &MessageOutput) -> MessageOutput {
        let effect = emitted(root_join, method::BOOSTS_INITIAL_JOINED);
        testing::call::<Boosts>(
            raw,
            self.command(self.root, effect.method_id, effect.body.clone(), 0, STAKE),
        )
    }

    fn complete_initial(&self, init: &MessageOutput) -> Vec<u8> {
        let raw = testing::state(init);
        let root = self.root_join(init);
        let reply = self.initial_reply(&raw, &root);
        assert_eq!(reply.status_code, 0);
        testing::applied(&raw, &reply)
    }

    fn fresh(&self) -> Vec<u8> {
        self.complete_initial(&self.initial())
    }

    fn joined_root_state(&self) -> Vec<u8> {
        testing::state(&self.root_join(&self.initial()))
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
        mut body: Vec<u8>,
        funded: u128,
        balance: u128,
    ) -> Call {
        if from == self.wallet && tee_market_api::nonce_stamped_boosts_command(method) {
            body.extend_from_slice(&1u64.to_le_bytes());
        }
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

    fn confirm_membership(&self, raw: &[u8], result: &MessageOutput) -> Vec<u8> {
        let mut call = self.command(
            self.root,
            method::ROOT_LEVEL_TRANSITION,
            result.callback_result_body.clone(),
            0,
            STAKE,
        );
        call.callback = Some(CallbackHeader {
            cause_address: avm(self.boosts),
            cause_msg_hash: [1; 32],
            status_code: result.status_code,
        });
        testing::applied(raw, &testing::call::<Boosts>(raw, call))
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
        testing::call_with_callback_request::<MiningRoot>(
            state,
            call,
            method::ROOT_LEVEL_TRANSITION,
        )
    }
}

fn ballot_rings(m: &Market, id: u64) -> (Address, [(Address, EventIntent); 2]) {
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
    (proposal, rings)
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
    nonce: Option<u64>,
) {
    let mut matching = output
        .event_intents
        .iter()
        .filter(|event| event.event_name == name);
    let event = matching.next().expect(name);
    assert!(matching.next().is_none());
    assert_eq!(event.kind, EventKind::External);
    assert_eq!(event.topics, [boosts.0.to_vec()]);
    let mut fields = fields.to_vec();
    if let Some(nonce) = nonce {
        fields.push(("nonce", EventValue::U64(nonce)));
    }
    fields.sort_by_key(|f| f.0);
    assert_eq!(event.fields_binary, common::event_fields(&fields));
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
    let initial = m.complete_initial(&m.init(None, &[]));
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
        None,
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
        Some(1),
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
        Some(1),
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
        refused(
            testing::call::<Boosts>(&pending, call),
            if method == method::BOOSTS_PAID {
                status::MALFORMED
            } else {
                status::NOT_READY
            },
        );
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
    let key_before = tests::state(&pending).wallet_key;
    let counted = testing::call::<Boosts>(&pending, count);
    assert!(counted.outbound_intents.is_empty());
    let pending = testing::state(&counted);
    assert_eq!(tests::state(&pending).offers, 2);
    assert_eq!(tests::state(&pending).wallet_key, key_before);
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
    let update = EpochLevelUpdate::from_body(&effect.body).unwrap().0;
    assert_eq!(update.imported, STAKE);
    assert!(!update.join);
    refused(
        m.transition(&m.joined_root_state(), effect, m.wallet),
        status::UNAUTHORIZED,
    );
    let root = RootState::from_bytes(&testing::state(&m.transition(
        &m.joined_root_state(),
        effect,
        m.boosts,
    )))
    .unwrap();
    assert_eq!((root.total_locked, root.levels[23]), (STAKE, 1));
    refused(m.set(&active, &signed, STAKE), status::NOT_READY);
    refused(m.fund(&active, 1, STAKE + 1), status::NOT_READY);
}

#[test]
fn activation_locks_the_whole_balance_for_voting_and_root_accounting() {
    let m = Market::new();
    let initial = m.fresh();
    let zero = m.set(&initial, &m.record(1, 0), 0);
    assert_eq!(tests::state(&testing::state(&zero)).level, 23);
    assert_eq!(tests::state(&testing::state(&zero)).locked, 0);
    // A zero threshold still recognizes every actually prefunded NACKL.
    let prefunded = m.set(&initial, &m.record(1, 0), 2 * STAKE);
    assert_eq!(tests::state(&testing::state(&prefunded)).locked, 2 * STAKE);
    let imported =
        EpochLevelUpdate::from_body(&emitted(&prefunded, method::ROOT_LEVEL_TRANSITION).body)
            .unwrap()
            .0;
    assert_eq!(imported.imported, 2 * STAKE);
    let event = prefunded
        .event_intents
        .iter()
        .find(|e| e.event_name == tee_market_api::event::BOOSTS_MIGRATION_ACTIVATED)
        .unwrap();
    assert_eq!(testing::field(event, "required"), Some(0));
    assert_eq!(testing::field(event, "held"), Some(2 * STAKE));

    let pending = testing::state(&m.set(&initial, &m.record(1, STAKE), 0));
    let activate = m.fund(&pending, 2 * STAKE, 2 * STAKE);
    let active = testing::state(&activate);
    assert_eq!(tests::state(&active).locked, 2 * STAKE);
    let transition = m.transition(
        &m.joined_root_state(),
        emitted(&activate, method::ROOT_LEVEL_TRANSITION),
        m.boosts,
    );
    let root = testing::state(&transition);
    let active = m.confirm_membership(&active, &transition);
    assert_eq!(
        RootState::from_bytes(&root).unwrap().total_locked,
        2 * STAKE
    );
    let event = activate
        .event_intents
        .iter()
        .find(|e| e.event_name == tee_market_api::event::BOOSTS_MIGRATION_ACTIVATED)
        .unwrap();
    assert_eq!(testing::field(event, "required"), Some(STAKE));
    assert_eq!(testing::field(event, "held"), Some(2 * STAKE));
    let (proposal, rings) = ballot_rings(&m, 1);
    let vote = tee_market_api::BoostsVote {
        id: 1,
        proposal,
        choice: CHOICE_YES,
        amount: 2 * STAKE,
        wallet_key: OWNER,
    };
    let call = m.command(m.wallet, method::BOOSTS_VOTE, vote.to_body(), 0, 2 * STAKE);
    let voted = testing::call_with_events::<Boosts>(&active, call, &rings);
    assert_eq!(voted.status_code, 0, "{voted:?}");
    let sent = emitted(&voted, method::MINING_VOTE_VOTE);
    assert_eq!(sent.extra[0].amount, 2 * STAKE);
    let in_flight = tests::state(&testing::state(&voted));
    assert_eq!(in_flight.locked, 0);
    assert_eq!(in_flight.pending_votes[0].record.locked, 2 * STAKE);
    let acknowledged = testing::call::<Boosts>(
        &testing::state(&voted),
        m.command(
            proposal,
            method::BOOSTS_VOTE_RESULT,
            VoteResult {
                id: 1,
                choice: CHOICE_YES,
                locked: 2 * STAKE,
                amount: 2 * STAKE,
                accepted: true,
            }
            .to_body(),
            0,
            0,
        ),
    );
    assert_eq!(acknowledged.status_code, 0, "{acknowledged:?}");
    assert_eq!(
        tests::state(&testing::state(&acknowledged)).committed(),
        2 * STAKE
    );
    let too_much = tee_market_api::BoostsVote {
        amount: 2 * STAKE + 1,
        ..vote
    };
    refused(
        testing::call::<Boosts>(
            &active,
            m.command(
                m.wallet,
                method::BOOSTS_VOTE,
                too_much.to_body(),
                0,
                2 * STAKE,
            ),
        ),
        status::MALFORMED,
    );
    let withdraw = m.withdraw(&active, 2 * STAKE);
    let payout = emitted(&withdraw, method::RECEIVE);
    assert_eq!(addr(payout.destination), m.wallet);
    assert_eq!(payout.extra[0].amount, 2 * STAKE);
    let effect = emitted(&withdraw, method::ROOT_LEVEL_TRANSITION);
    let update = EpochLevelUpdate::from_body(&effect.body).unwrap().0;
    assert_eq!((update.unlocked, update.imported), (2 * STAKE, 0));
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
        Some(1),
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
    assert!(withdraw
        .outbound_intents
        .iter()
        .all(|effect| effect.method_id != method::ROOT_LEVEL_TRANSITION));
    assert_eq!(state.wallet_key, Some(OWNER));
    assert_eq!(state.root_level, Some(0));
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
    let transition = m.transition(
        &m.joined_root_state(),
        emitted(&activate, method::ROOT_LEVEL_TRANSITION),
        m.boosts,
    );
    let root_state = testing::state(&transition);
    let active = m.confirm_membership(&active, &transition);
    assert_eq!(tests::state(&active).locked, 2 * STAKE);
    assert_eq!(
        RootState::from_bytes(&root_state).unwrap().total_locked,
        2 * STAKE
    );
    let id = 1;
    let (proposal, rings) = ballot_rings(&m, id);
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
    let delta =
        EpochLevelUpdate::from_body(&emitted(&withdrawal, method::ROOT_LEVEL_TRANSITION).body)
            .unwrap()
            .0;
    assert_eq!((delta.unlocked, delta.imported), (STAKE, 0));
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
            let membership_tail = state
                .membership
                .as_ref()
                .map(|m| 4 + m.to_bytes().len())
                .unwrap_or(0);
            let migration_last = encoded.len() - membership_tail - 1;
            encoded[migration_last] = 1;
            assert!(BoostsState::from_bytes(&encoded).is_err());
        }
    }
}

mod activation;
mod waiting;
mod whole_addresses;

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

mod without_custody;

#[test]
fn initial_join_reply_serializes_migration_import_or_cancel_without_second_join() {
    let m = Market::new();
    let init = m.initial();
    let pending = testing::state(&init);
    let root = m.root_join(&init);
    let root_raw = testing::state(&root);
    let rs = RootState::from_bytes(&root_raw).unwrap();
    assert_eq!(rs.levels[0], 1);
    assert_eq!(rs.total_locked, 0);
    // Migration can activate before the initial ordinary response arrives.
    let active = m.set(&pending, &m.record(1, STAKE), STAKE);
    assert_eq!(active.status_code, 0);
    assert!(active.outbound_intents.is_empty());
    let active = testing::state(&active);
    let state = tests::state(&active);
    assert_eq!((state.level, state.locked), (23, STAKE));
    assert!(
        state
            .membership
            .as_ref()
            .unwrap()
            .pending
            .unwrap()
            .initial_join
    );
    assert_eq!(state.membership.unwrap().imported, STAKE);
    let confirmed = m.initial_reply(&active, &root);
    assert_eq!(confirmed.status_code, 0);
    let transition = emitted(&confirmed, method::ROOT_LEVEL_TRANSITION);
    let update = EpochLevelUpdate::from_body(&transition.body).unwrap().0;
    assert_eq!(
        (
            update.join,
            update.old_level,
            update.new_level,
            update.imported
        ),
        (false, 0, 23, STAKE)
    );
    let imported = m.transition(&root_raw, transition, m.boosts);
    let root_after = RootState::from_bytes(&testing::state(&imported)).unwrap();
    assert_eq!(
        (
            root_after.levels[0],
            root_after.levels[23],
            root_after.total_locked
        ),
        (0, 1, STAKE)
    );
    // An alternative cancellation before the initial reply retains the key and pending level zero.
    let cancel = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_CANCEL,
        common::abi_bytes(&[]),
        0,
        0,
    );
    let cancelled = testing::state(&testing::call::<Boosts>(&pending, cancel));
    let before = tests::state(&cancelled);
    assert_eq!(before.wallet_key, Some(OWNER));
    assert!(before.membership.unwrap().pending.unwrap().initial_join);
    let reply = m.initial_reply(&cancelled, &root);
    assert_eq!(reply.status_code, 0);
    assert!(reply.outbound_intents.is_empty());
    let after = tests::state(&testing::applied(&cancelled, &reply));
    assert_eq!(after.root_level, Some(0));
    assert!(after.membership.unwrap().pending.is_none());
}

/// Every signed byte of a record belongs to its signature.
#[test]
fn a_record_with_any_signed_byte_changed_is_refused() {
    let m = Market::new();
    let raw = m.fresh();
    let record = m.record(1, STAKE);
    assert_eq!(record.signing_bytes(m.root, m.wallet, m.boosts).len(), 595);
    let body = record.to_body();
    let (signed, end) = (body.len() - 64 - 365, body.len() - 64);
    assert_eq!(body[signed..signed + 32], OWNER);
    let send = |body| {
        let call = m.command(testing::a(51), method::BOOSTS_MIGRATION_SET, body, 0, 0);
        testing::call::<Boosts>(&raw, call)
    };
    for at in signed..end {
        let mut changed = body.clone();
        changed[at] ^= 1;
        refused(send(changed), status::UNAUTHORIZED);
    }
    assert_eq!(send(body).status_code, 0);
}

/// The last base unit of `required_nackl` activates, and any contract may bring the record.
#[test]
fn the_last_base_unit_activates_700_boosts() {
    let m = Market::new();
    let mut record = m.record(1, 3_000_000_000);
    record.data.boost_count = 700;
    record.signature = sign(1, &record.signing_bytes(m.root, m.wallet, m.boosts));
    let stranger = testing::a(77);
    let call = m.command(
        stranger,
        method::BOOSTS_MIGRATION_SET,
        record.to_body(),
        0,
        0,
    );
    let raw = testing::state(&testing::call::<Boosts>(&m.fresh(), call));
    let short = testing::state(&m.fund(&raw, 2_999_999_999, 2_999_999_999));
    let s = tests::state(&short);
    assert_eq!((s.level, s.balance, s.locked), (0, 0, 0));
    assert!(matches!(s.migration.unwrap().phase, Phase::Pending(_)));
    let full = m.fund(&short, 1, 3_000_000_000);
    let s = tests::state(&testing::state(&full));
    assert_eq!((s.level, s.balance, s.locked), (23, 700, 3_000_000_000));
    assert!(matches!(s.migration.unwrap().phase, Phase::Active(_)));

    // An active Boosts takes neither this record nor another one, and no deposit.
    let active = testing::state(&full);
    let mut other = record.clone();
    other.data.boost_count = 701;
    other.signature = sign(1, &other.signing_bytes(m.root, m.wallet, m.boosts));
    for record in [&record, &other] {
        refused(m.set(&active, record, 3_000_000_000), status::NOT_READY);
    }
    refused(m.fund(&active, 5, 3_000_000_005), status::NOT_READY);
}

/// Deposits count whether they come before the key, before the record or after it.
#[test]
fn deposits_before_the_key_and_before_the_record_count() {
    let m = Market::new();
    let one = STAKE / 3;
    let waiting = testing::state(&m.init(Some(m.root), &[]));
    let first = testing::state(&m.fund(&waiting, one, one));
    let published = m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY);
    let keyed = testing::state(&m.check_key(&first, m.wallet, Some(m.root), &[published]));
    let second = testing::state(&m.fund(&keyed, one, 2 * one));
    let stored = testing::state(&m.set(&second, &m.record(1, 3 * one), 2 * one));
    for raw in [&first, &keyed, &second, &stored] {
        assert_eq!((tests::state(raw).level, tests::state(raw).locked), (0, 0));
        assert!(tests::state(raw).migration.unwrap().pending());
    }
    let active = tests::state(&testing::state(&m.fund(&stored, one, 3 * one)));
    assert_eq!((active.level, active.locked), (23, 3 * one));

    let mut nothing = m.record(1, 0);
    nothing.signature = sign(1, &nothing.signing_bytes(m.root, m.wallet, m.boosts));
    let active = tests::state(&testing::state(&m.set(&m.fresh(), &nothing, 0)));
    assert_eq!((active.level, active.locked), (23, 0));
    assert!(matches!(active.migration.unwrap().phase, Phase::Active(_)));
}

/// Only the own wallet deposits and cancels, with an empty value.
#[test]
fn a_foreign_deposit_and_a_malformed_cancellation_change_nothing() {
    let m = Market::new();
    let empty = || common::abi_bytes(&[]);
    for raw in [testing::state(&m.init(Some(m.root), &[])), m.fresh()] {
        let send = |from, method, body, funded| {
            testing::call::<Boosts>(&raw, m.command(from, method, body, funded, 4 * STAKE))
        };
        for who in [testing::a(77), m.root] {
            let deposit = send(who, method::BOOSTS_MIGRATION_FUND, empty(), STAKE);
            refused(deposit, status::UNAUTHORIZED);
            let cancel = send(who, method::BOOSTS_MIGRATION_CANCEL, empty(), 0);
            refused(cancel, status::UNAUTHORIZED);
        }
        let one_byte = common::abi_bytes(&[0]);
        let cancel = send(m.wallet, method::BOOSTS_MIGRATION_CANCEL, one_byte, 0);
        refused(cancel, status::MALFORMED);
        let cancel = send(m.wallet, method::BOOSTS_MIGRATION_CANCEL, empty(), 0);
        let raw = testing::state(&cancel);
        assert_eq!(
            (tests::state(&raw).level, tests::state(&raw).balance),
            (0, 0)
        );
        let paid = m.withdraw(&raw, 4 * STAKE);
        let to_wallet = emitted(&paid, method::RECEIVE);
        assert_eq!(to_wallet.destination, avm(m.wallet));
        assert_eq!(to_wallet.extra[0].currency_id, NACKL_CURRENCY_ID);
        assert_eq!(to_wallet.extra[0].amount, 4 * STAKE);
    }
}

/// One base unit less than the root's call and its route keeps the migration pending; SHELL from
/// anyone and the same deposit again activate it.
#[test]
fn shell_from_anyone_completes_an_activation_that_lacked_one_base_unit() {
    let m = Market::new();
    let raw = testing::state(&m.set(&m.fresh(), &m.record(1, STAKE), 0));
    let deposit = |shell| {
        let body = common::abi_bytes(&[]);
        let mut call = m.command(m.wallet, method::BOOSTS_MIGRATION_FUND, body, STAKE, STAKE);
        call.balance = vec![(NACKL_CURRENCY_ID, STAKE), (SHELL_CURRENCY_ID, shell)];
        testing::call::<Boosts>(&raw, call)
    };
    // The root's call, its route and its callback.
    let need = tee_market_api::BOOSTS_MEMBERSHIP_FUNDING;
    refused(deposit(need - 1), status::NOT_COVERED);
    let mut gift = m.command(
        testing::a(77),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        0,
        0,
    );
    gift.value = vec![(SHELL_CURRENCY_ID, 1)];
    let gift = testing::call::<Boosts>(&raw, gift);
    assert_eq!(gift.status_code, 0);
    assert!(gift.outbound_intents.is_empty());
    let active = deposit(need);
    assert_eq!(active.outbound_intents.len(), 1);
    let transition = emitted(&active, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(transition.extra, common::shell(10_000_000));
    let s = tests::state(&testing::state(&active));
    assert!(matches!(s.migration.unwrap().phase, Phase::Active(_)));
}

/// Idle time before the activation earns nothing.
#[test]
fn idle_time_counts_from_the_activation_on() {
    let m = Market::new();
    let record = m.record(1, STAKE);
    let raw = testing::state(&m.set(&m.fresh(), &record, 0));
    let result = m.fund(&raw, STAKE, STAKE);
    let effect = emitted(&result, method::ROOT_LEVEL_TRANSITION);
    let answer = m.transition(&m.joined_root_state(), effect, m.boosts);
    let raw = m.confirm_membership(&testing::state(&result), &answer);
    let start = u64::from(NOW + 100);
    assert_eq!(tests::state(&raw).credited_through, start);
    let body = tee_market_api::IdleCredit {
        earned_from: start - 100,
        earned_to: start + 50,
    }
    .to_body();
    let mut call = m.command(m.root, method::BOOSTS_IDLE_CREDIT, body, 0, STAKE);
    call.time = NOW + 200;
    let raw = testing::state(&testing::call::<Boosts>(&raw, call));
    let s = tests::state(&raw);
    assert_eq!((s.balance, s.credited_through), (81 + 50, start + 50));
}

/// The key is captured only from a valid point in an event of the root.
#[test]
fn a_ring_without_a_valid_key_leaves_the_boosts_waiting_for_it() {
    let m = Market::new();
    let published = m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY);
    assert_eq!(published.kind, EventKind::Internal);
    assert_eq!(published.topics, [m.root.0.to_vec()]);
    assert_eq!(
        published.fields_binary,
        common::event_fields(&[("public_key", EventValue::Data(key(1).to_vec()))])
    );
    let no_point = [2; 32];
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&no_point).is_err());
    let mut invalid = published.clone();
    invalid.fields_binary =
        common::event_fields(&[("public_key", EventValue::Data(no_point.to_vec()))]);
    let mut renamed = published.clone();
    renamed.event_name = "tee.boosts.migration_pending".into();
    for (source, events) in [
        (None, vec![]),
        (Some(m.root), vec![]),
        (Some(m.root), vec![invalid]),
        (Some(m.root), vec![renamed]),
        (Some(testing::a(77)), vec![published.clone()]),
    ] {
        let migration = tests::state(&testing::state(&m.init(source, &events))).migration;
        let migration = migration.unwrap();
        assert!(migration.key.is_none());
        assert!(matches!(migration.phase, Phase::AwaitingKey));
    }
    // Two publications: the newest one counts.
    let second = m.key_event(2, method::ROOT_SET_BOOST_PUBLIC_KEY);
    let raw = testing::state(&m.init(Some(m.root), &[published, second]));
    assert_eq!(tests::state(&raw).migration.unwrap().key, Some(key(2)));
}

#[test]
fn a_wallet_and_an_unrelated_account_can_each_supply_the_record_but_neither_can_replace_it() {
    let m = Market::new();
    let record = m.record(1, 3_000_000_000);
    let mut states = Vec::new();
    for sender in [m.wallet, testing::a(51)] {
        let call = m.command(sender, method::BOOSTS_MIGRATION_SET, record.to_body(), 0, 0);
        let out = testing::call::<Boosts>(&m.fresh(), call);
        assert_eq!(out.status_code, 0);
        let raw = testing::state(&out);
        assert!(matches!(
            tests::state(&raw).migration.unwrap().phase,
            Phase::Pending(_)
        ));
        refused(m.set(&raw, &record, 0), status::NOT_READY);
        states.push(raw);
    }
    assert_eq!(states[0], states[1]);
}

#[test]
fn three_equal_deposits_bracket_key_capture_and_submission_and_only_the_last_activates() {
    let m = Market::new();
    let one = 1_000_000_000;
    let initial = m.complete_initial(&m.init(None, &[]));
    let first = m.fund(&initial, one, one);
    let raw = testing::state(&first);
    let published = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    let keyed = testing::state(&m.check_key(&raw, m.wallet, Some(m.root), &published));
    let second = m.fund(&keyed, one, 2 * one);
    let record = m.record(1, 3 * one);
    let stored = m.set(&testing::state(&second), &record, 2 * one);
    for (out, held, has_record) in [
        (&first, one, false),
        (&second, 2 * one, false),
        (&stored, 2 * one, true),
    ] {
        assert!(out.outbound_intents.is_empty());
        let s = tests::state(&testing::state(out));
        assert_eq!((s.level, s.locked, s.balance), (0, 0, 0));
        migration_event(
            out,
            m.boosts,
            tee_market_api::event::BOOSTS_MIGRATION_PENDING,
            &[
                ("has_record", EventValue::U64(u64::from(has_record))),
                ("held", EventValue::U128(held)),
                (
                    "required",
                    EventValue::U128(if has_record { 3 * one } else { 0 }),
                ),
            ],
            if has_record { None } else { Some(1) },
        );
    }
    for out in [
        m.fund(&testing::state(&stored), one, 3 * one),
        m.set(&m.fresh(), &m.record(1, 0), 0),
    ] {
        let state = tests::state(&testing::state(&out));
        assert_eq!((state.level, state.balance), (23, 81));
        assert!(matches!(state.migration.unwrap().phase, Phase::Active(_)));
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(
            out.outbound_intents[0].method_id,
            method::ROOT_LEVEL_TRANSITION
        );
        assert!(!out.event_intents.is_empty());
    }
}

#[test]
fn the_refused_final_deposit_can_be_repeated_after_an_unrelated_sender_pays_one_shell_unit() {
    let m = Market::new();
    let pending = testing::state(&m.set(&m.fresh(), &m.record(1, STAKE), 0));
    let need = tee_market_api::BOOSTS_MEMBERSHIP_FUNDING;
    let mut deposit = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_FUND,
        common::abi_bytes(&[]),
        STAKE,
        STAKE,
    );
    deposit.balance = vec![(NACKL_CURRENCY_ID, STAKE), (SHELL_CURRENCY_ID, need - 1)];
    refused(
        testing::call::<Boosts>(&pending, deposit.clone()),
        status::NOT_COVERED,
    );
    let mut gift = m.command(
        testing::a(77),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        0,
        0,
    );
    gift.value = vec![(SHELL_CURRENCY_ID, 1)];
    gift.balance = vec![(SHELL_CURRENCY_ID, need)];
    let received = testing::call::<Boosts>(&pending, gift);
    assert_eq!(received.status_code, 0);
    assert!(received.outbound_intents.is_empty());
    let saved = testing::state(&received);
    assert_eq!(saved, pending);
    deposit.balance[1].1 += 1;
    let out = testing::call::<Boosts>(&saved, deposit);
    assert_eq!(out.outbound_intents.len(), 1);
    let transition = emitted(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(transition.extra, common::shell(10_000_000));
    assert_eq!(
        transition.fuel_fee_shells,
        tee_market_api::ROOT_LEVEL_TRANSITION_FUEL
    );
    let active = tests::state(&testing::state(&out));
    assert_eq!(active.locked, STAKE);
    assert!(matches!(active.migration.unwrap().phase, Phase::Active(_)));
}

#[test]
fn funded_startup_import_preserves_custody_and_confirms_root_membership() {
    let m = Market::new();
    let pending = testing::state(&m.set(&m.fresh(), &m.record(1, STAKE), 0));
    // Ordinary observed native startup leaves this much spendable balance
    // after the extra four-SHELL child reserve; the exact actual balance is
    // host/fee/rent dependent. No further top-up is needed for this fixture.
    let available = 10_823_080_476;
    assert_eq!(tee_market_api::BOOSTS_DEPLOY_FUNDING, 26_000_000_000);
    assert_eq!(tee_market_api::BOOSTS_MEMBERSHIP_FUNDING, 3_010_000_000);
    let mut deposit = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_FUND,
        common::abi_bytes(&[]),
        STAKE,
        STAKE,
    );
    deposit.balance = vec![(NACKL_CURRENCY_ID, STAKE), (SHELL_CURRENCY_ID, available)];
    let out = testing::call::<Boosts>(&pending, deposit);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    let effect = emitted(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(effect.extra, common::shell(tee_market_api::ROOT_FEE));
    assert_eq!(
        effect.fuel_fee_shells,
        tee_market_api::ROOT_LEVEL_TRANSITION_FUEL
    );
    let active = testing::state(&out);
    assert!(!tests::state(&active).voting_custody_ready());
    let root = m.transition(&m.joined_root_state(), effect, m.boosts);
    assert_eq!(root.status_code, 0);
    let state = RootState::from_bytes(&testing::state(&root)).unwrap();
    assert_eq!((state.total_locked, state.levels[23]), (STAKE, 1));
    let confirmed_raw = m.confirm_membership(&active, &root);
    let confirmed = tests::state(&confirmed_raw);
    assert!(confirmed.voting_custody_ready());
    assert_eq!(
        (confirmed.level, confirmed.balance, confirmed.locked),
        (23, 81, STAKE)
    );
    assert_eq!(confirmed.root_level, Some(23));
    // The existing ordinary, funded vote is available once the Root has
    // committed the imported custody and its native acknowledgement arrived.
    let (proposal, rings) = ballot_rings(&m, 1);
    let ballot = tee_market_api::BoostsVote {
        id: 1,
        proposal,
        choice: CHOICE_YES,
        amount: STAKE,
        wallet_key: OWNER,
    };
    let vote = testing::call_with_events::<Boosts>(
        &confirmed_raw,
        m.command(m.wallet, method::BOOSTS_VOTE, ballot.to_body(), 0, STAKE),
        &rings,
    );
    assert_eq!(vote.status_code, 0);
    let sent = emitted(&vote, method::MINING_VOTE_VOTE);
    assert_eq!(sent.extra[0].amount, STAKE);
    let voted = tests::state(&testing::applied(&confirmed_raw, &vote));
    assert_eq!(voted.locked, 0);
    assert_eq!(voted.pending_votes.len(), 1);
    assert_eq!(voted.pending_votes[0].record.locked, STAKE);
    assert_eq!(voted.pending_votes[0].record.free, 0);
    // Independently, an ordinary proposal's initial ballot uses the same recognized lock.
    let business_funding = tee_market_api::provider_funding::PROPOSE_ATTACHMENT;
    let mut proposal = m.command(
        m.wallet,
        method::BOOSTS_PROPOSE,
        tee_market_api::FundedPropose {
            proposal: tee_market_api::Propose {
                endpoint: b"https://provider.example/v1".to_vec(),
                action: tee_market_api::ACTION_ADMIT,
                choice: CHOICE_YES,
                wallet_key: OWNER,
                amount: STAKE,
                request_id: 0,
            },
            business_funding,
        }
        .to_body(),
        0,
        STAKE,
    );
    proposal.value = vec![(SHELL_CURRENCY_ID, business_funding)];
    proposal.balance = vec![
        (NACKL_CURRENCY_ID, STAKE),
        (SHELL_CURRENCY_ID, SHELL + business_funding),
    ];
    let opened = testing::call::<Boosts>(&confirmed_raw, proposal);
    assert_eq!(opened.status_code, 0);
    assert_eq!(
        emitted(&opened, method::ROOT_PROPOSE).extra[0].amount,
        STAKE
    );
    let proposed = tests::state(&testing::applied(&confirmed_raw, &opened));
    assert_eq!(proposed.locked, 0);
    assert_eq!(proposed.pending_votes.len(), 1);
    assert_eq!(proposed.pending_votes[0].record.locked, STAKE);
    assert_eq!(proposed.pending_votes[0].record.free, 0);
}

#[test]
fn no_field_of_an_accepted_source_record_can_be_rewritten_without_a_new_signature() {
    let m = Market::new();
    let signed = m.record(1, STAKE);
    let pending = m.fresh();
    let variants: [fn(&mut BoostsMigrationData); 11] = [
        |d| d.source_network[0] ^= 1,
        |d| d.multifactor.account_id[0] ^= 1,
        |d| d.popit_game.account_id[0] ^= 1,
        |d| d.tvm_boost.account_id[0] ^= 1,
        |d| d.source_state[0] ^= 1,
        |d| d.database_revision[0] ^= 1,
        |d| d.bridge_reference[0] ^= 1,
        |d| d.level -= 1,
        |d| d.boost_count -= 1,
        |d| d.required_nackl -= 1,
        |d| d.required_nackl += 1,
    ];
    for change in variants {
        let mut changed = signed.clone();
        change(&mut changed.data);
        refused(m.set(&pending, &changed, 0), status::UNAUTHORIZED);
    }
    assert_eq!(m.set(&pending, &signed, 0).status_code, 0);
}

#[test]
fn activation_closes_both_deployment_selectors_and_never_admits_a_second_record() {
    let m = Market::new();
    let signed = m.record(1, 0);
    let active = testing::state(&m.set(&m.fresh(), &signed, 0));
    let next = m.record(1, STAKE);
    for record in [&signed, &next] {
        refused(m.set(&active, record, 0), status::NOT_READY);
    }
    for selector in [0, method::INIT_WITH_MIGRATION] {
        let call = m.init_call(selector);
        let raw = Market::input_with_key_read(&active, &call, true, Some(m.root), &[]);
        let out = Boosts::init(decode_message_input(&raw).unwrap());
        assert_ne!(out.status_code, 0);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
}

#[test]
fn each_pending_phase_rejects_a_one_byte_cancellation_even_after_four_whole_coins() {
    let m = Market::new();
    let held = 4_000_000_000;
    let waiting = testing::state(&m.set(&m.fresh(), &m.record(1, held + 1), 0));
    for raw in [m.complete_initial(&m.init(None, &[])), m.fresh(), waiting] {
        let funded = testing::state(&m.fund(&raw, held, held));
        for (sender, body, code) in [
            (m.wallet, vec![0], 1002),
            (testing::a(51), Vec::new(), 1001),
        ] {
            let call = m.command(
                sender,
                method::BOOSTS_MIGRATION_CANCEL,
                common::abi_bytes(&body),
                0,
                held,
            );
            refused(testing::call::<Boosts>(&funded, call), code);
        }
        let cancelled = testing::call::<Boosts>(
            &funded,
            m.command(
                m.wallet,
                method::BOOSTS_MIGRATION_CANCEL,
                common::abi_bytes(&[]),
                0,
                held,
            ),
        );
        let raw = testing::state(&cancelled);
        assert_eq!(
            (tests::state(&raw).level, tests::state(&raw).balance),
            (0, 0)
        );
        let withdrawn = m.withdraw(&raw, held);
        let out = emitted(&withdrawn, method::RECEIVE);
        assert_eq!(out.destination, avm(m.wallet));
        assert_eq!(out.extra[0].amount, held);
    }
}

#[test]
fn the_key_publication_has_only_the_root_topic_and_the_key_data_on_each_rotation() {
    let m = Market::new();
    let mut state = m.root_state.clone();
    for (selector, seed) in [
        (method::ROOT_SET_BOOST_PUBLIC_KEY, 1),
        (method::ROOT_SET_BOOST_PUBLIC_KEY, 2),
    ] {
        let call = m.setter(Caller::Internal(testing::multisig()), selector, key(seed));
        let out = testing::call::<MiningRoot>(&state, call);
        let [event] = &out.event_intents[..] else {
            panic!("one publication")
        };
        assert_eq!(event.kind, EventKind::Internal);
        assert_eq!(event.topics, [m.root.0.to_vec()]);
        assert_eq!(
            event.fields_binary,
            common::event_fields(&[("public_key", EventValue::Data(key(seed).to_vec()))])
        );
        state = testing::state(&out);
    }
}

#[test]
fn no_second_record_or_restart_can_replace_a_cancelled_or_an_active_migration() {
    let m = Market::new();
    let signed = m.record(1, 0);
    let first = m.fresh();
    let cancelled = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_CANCEL,
        common::abi_bytes(&[]),
        0,
        0,
    );
    let cancelled = testing::state(&testing::call::<Boosts>(&first, cancelled));
    let live = testing::state(&m.set(&first, &signed, 0));
    for raw in [cancelled, live] {
        let before = tests::state(&raw);
        let snapshot = (before.level, before.balance, before.locked);
        for other in [&signed, &m.record(1, STAKE)] {
            refused(m.set(&raw, other, 0), 1005);
        }
        let raw_again = Market::input_with_key_read(
            &raw,
            &m.init_call(method::INIT_WITH_MIGRATION),
            true,
            Some(m.root),
            &[],
        );
        let out = Boosts::init(decode_message_input(&raw_again).unwrap());
        assert_ne!(out.status_code, 0);
        assert!(out.state_update.is_none());
        let after = tests::state(&raw);
        assert_eq!((after.level, after.balance, after.locked), snapshot);
    }
}

#[test]
fn the_three_units_before_a_record_and_two_after_a_record_start_at_the_signed_level() {
    let m = Market::new();
    let mut record = m.record(1, 3_000_000_000);
    record.data.boost_count = 700;
    record.signature = sign(1, &record.signing_bytes(m.root, m.wallet, m.boosts));
    let raw = testing::state(&m.set(&m.fresh(), &record, 0));
    let below = m.fund(&raw, 2_999_999_999, 2_999_999_999);
    let pending = testing::state(&below);
    assert!(below.outbound_intents.is_empty());
    let activated = m.fund(&pending, 1, 3_000_000_000);
    let saved = testing::state(&activated);
    let state = tests::state(&saved);
    assert_eq!((state.balance, state.locked), (700, 3_000_000_000));
    let effect = emitted(&activated, method::ROOT_LEVEL_TRANSITION);
    let transition = EpochLevelUpdate::from_body(&effect.body).unwrap().0;
    assert_eq!(transition.imported, 3_000_000_000);
    for other in [&record, &m.record(1, 0)] {
        refused(m.set(&saved, other, 3_000_000_000), 1005);
    }
    refused(m.fund(&saved, 5, 3_000_000_005), 1005);
}

#[test]
fn a_waiting_account_does_not_spend_its_last_route_before_the_record_can_activate() {
    let m = Market::new();
    let pending = testing::state(&m.set(&m.fresh(), &m.record(1, STAKE), 0));
    let mut trigger = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_FUND,
        common::abi_bytes(&[]),
        STAKE,
        STAKE,
    );
    for (funds, expected) in [
        (tee_market_api::BOOSTS_MEMBERSHIP_FUNDING - 1, 1007),
        (tee_market_api::BOOSTS_MEMBERSHIP_FUNDING, 0),
        (2 * tee_market_api::BOOSTS_MEMBERSHIP_FUNDING, 0),
    ] {
        trigger.balance = vec![(NACKL_CURRENCY_ID, STAKE), (SHELL_CURRENCY_ID, funds)];
        let answer = testing::call::<Boosts>(&pending, trigger.clone());
        assert_eq!(answer.status_code, expected);
        if expected != 0 {
            refused(answer, expected);
            continue;
        }
        let [route] = &answer.outbound_intents[..] else {
            panic!("one transition")
        };
        let cost = route.extra[0].amount + route.fuel_fee_shells + tee_market_api::DELIVERY_FEE;
        assert_eq!(
            cost,
            tee_market_api::BOOSTS_MEMBERSHIP_FUNDING - tee_market_api::CALLBACK_FEE
        );
        assert_eq!(
            funds - cost,
            if funds == tee_market_api::BOOSTS_MEMBERSHIP_FUNDING {
                tee_market_api::CALLBACK_FEE
            } else {
                tee_market_api::BOOSTS_MEMBERSHIP_FUNDING + tee_market_api::CALLBACK_FEE
            }
        );
    }
}

#[test]
fn the_same_wallet_can_check_the_key_only_after_an_opt_in_deploy() {
    let m = Market::new();
    let events = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    for selector in [
        0,
        method::INIT_WITH_MIGRATION,
        method::INIT_WITH_MIGRATION + 1,
    ] {
        let init = m.init_call(selector);
        let raw = Market::input_with_key_read(&[], &init, true, Some(m.root), &events);
        let out = Boosts::init(decode_message_input(&raw).unwrap());
        if selector == method::INIT_WITH_MIGRATION + 1 {
            assert_eq!(out.status_code, status::MALFORMED);
            assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
            continue;
        }
        assert_eq!(out.status_code, 0);
        let raw = testing::state(&out);
        for at in [NOW, NOW + 1, NOW + 1_000_000] {
            let mut c = m.command(
                m.wallet,
                method::BOOSTS_MIGRATION_CHECK_KEY,
                common::abi_bytes(&[]),
                0,
                0,
            );
            c.time = at;
            let input = Market::input_with_key_read(&raw, &c, false, Some(m.root), &events);
            let reply = Boosts::process_message(decode_message_input(&input).unwrap());
            assert_eq!(reply.status_code, if selector == 0 { 1005 } else { 0 });
            if selector == 0 {
                assert!(reply.state_update.is_none() && reply.outbound_intents.is_empty());
            }
        }
    }
}

#[test]
fn cancellation_preserves_the_pending_or_confirmed_zero_level() {
    let m = Market::new();
    let init = m.initial();
    let joined = m.root_join(&init);
    for confirmed in [false, true] {
        let raw = if confirmed {
            m.complete_initial(&init)
        } else {
            testing::state(&init)
        };
        let before = tests::state(&raw);
        let cancel = m.command(
            m.wallet,
            method::BOOSTS_MIGRATION_CANCEL,
            common::abi_bytes(&[]),
            0,
            0,
        );
        let out = testing::call::<Boosts>(&raw, cancel);
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty());
        let saved = testing::applied(&raw, &out);
        let after = tests::state(&saved);
        assert!(matches!(after.migration.unwrap().phase, Phase::Cancelled));
        assert_eq!(after.wallet_key, Some(OWNER));
        assert_eq!(after.membership, before.membership);
        assert_eq!(after.root_level, before.root_level);
        assert_eq!(after.level, 0);
        if !confirmed {
            let reply = m.initial_reply(&saved, &joined);
            assert_eq!(reply.status_code, 0);
            assert!(reply.outbound_intents.is_empty());
            assert_eq!(
                tests::state(&testing::applied(&saved, &reply)).root_level,
                Some(0)
            );
        }
    }
}

#[test]
fn a_signed_record_must_name_the_constructor_owner() {
    let m = Market::new();
    let raw = m.fresh();
    let mut other = m.record(1, STAKE);
    other.wallet_key[0] ^= 1;
    other.signature = sign(1, &other.signing_bytes(m.root, m.wallet, m.boosts));
    let rejected = m.set(&raw, &other, STAKE);
    assert_ne!(rejected.status_code, 0);
    assert!(rejected.state_update.is_none() && rejected.outbound_intents.is_empty());
    let ok = m.set(&raw, &m.record(1, STAKE), STAKE);
    assert_eq!(ok.status_code, 0);
    assert_eq!(tests::state(&testing::state(&ok)).locked, STAKE);
}

#[test]
fn an_import_waits_for_the_first_join_even_when_activation_is_immediate() {
    for (level, amount) in [(3, 500_000_000_000), (0, 0)] {
        let m = Market::new();
        let init = m.initial();
        assert_eq!(init.outbound_intents.len(), 1);
        let joined = m.root_join(&init);
        let mut record = m.record(1, amount);
        record.data.level = level;
        record.data.boost_count = 0;
        record.signature = sign(1, &record.signing_bytes(m.root, m.wallet, m.boosts));
        let activation = m.set(&testing::state(&init), &record, amount);
        assert_eq!(activation.status_code, 0);
        assert!(activation.outbound_intents.is_empty());
        let active = testing::state(&activation);
        let saved = tests::state(&active);
        assert!(matches!(saved.migration.unwrap().phase, Phase::Active(_)));
        assert_eq!((saved.level, saved.locked), (level, amount));
        let confirmed = m.initial_reply(&active, &joined);
        assert_eq!(confirmed.status_code, 0);
        assert_eq!(confirmed.outbound_intents.len(), usize::from(level != 0));
        let mut raw = testing::state(&joined);
        if level != 0 {
            let change = emitted(&confirmed, method::ROOT_LEVEL_TRANSITION);
            let u = EpochLevelUpdate::from_body(&change.body).unwrap().0;
            assert_eq!(
                (u.join, u.old_level, u.new_level, u.imported),
                (false, 0, 3, amount)
            );
            let imported = m.transition(&raw, change, m.boosts);
            assert_eq!(imported.status_code, 0);
            raw = testing::state(&imported);
        }
        let counts = RootState::from_bytes(&raw).unwrap();
        assert_eq!(counts.total_locked, amount);
        assert_eq!(counts.levels[level as usize], 1);
        let replay = m.initial_reply(&testing::applied(&active, &confirmed), &joined);
        assert_ne!(replay.status_code, 0);
        assert!(replay.outbound_intents.is_empty());
    }
}

#[test]
fn two_child_modes_join_the_same_population_without_a_purchase() {
    let mut m = Market::new();
    let mut counts = RootState::from_bytes(&m.root_state).unwrap();
    counts.levels[4] = 7;
    m.root_state = counts.to_bytes();
    for (index, owner) in [OWNER, [8; 32]].into_iter().enumerate() {
        let mut child = Market::new();
        child.wallet = k1::wallet(&child.shared, &owner);
        child.boosts = k1::boosts(&child.shared, &child.wallet);
        child.root_state = m.root_state.clone();
        let init = if index == 0 {
            testing::init::<Boosts>(child.init_call(0))
        } else {
            let mut c = child.init_call(method::INIT_WITH_MIGRATION);
            c.body = tests::with_metadata(
                testing::envelope(
                    child.shared.ids.packages.boosts,
                    child.wallet.account_id(),
                    &k1::boosts_salt(),
                    &k1::boosts_init(&child.shared),
                ),
                &[("wallet_key", EventValue::Data(owner.to_vec()))],
            );
            let bytes = Market::input_with_key_read(
                &[],
                &c,
                true,
                Some(child.root),
                &[child.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)],
            );
            Boosts::init(decode_message_input(&bytes).unwrap())
        };
        assert_eq!(init.status_code, 0);
        let saved = tests::state(&testing::state(&init));
        assert_eq!(saved.wallet_key, Some(owner));
        assert_eq!(saved.locked, 0);
        assert_eq!(saved.migration.is_some(), index == 1);
        assert_eq!(init.outbound_intents.len(), 1);
        assert_eq!(
            emitted(&init, method::ROOT_INITIAL_JOIN).body,
            owner.to_body()
        );
        let result = child.root_join(&init);
        m.root_state = testing::state(&result);
        let after = RootState::from_bytes(&m.root_state).unwrap();
        assert_eq!(after.levels[4], 7);
        assert_eq!(after.levels[0], index as i64 + 1);
        assert_eq!(after.levels.iter().sum::<i64>(), 8 + index as i64);
        assert_eq!(after.total_locked, 0);
        assert_eq!(result.outbound_intents.len(), 1);
        let answer = emitted(&result, method::BOOSTS_INITIAL_JOINED);
        assert_eq!(answer.destination, avm(child.boosts));
        assert_eq!(answer.body, (1000u64, 0u8).to_body());
    }
}

#[test]
fn the_deploy_metadata_names_the_owner_outside_the_address_preimage() {
    let m = Market::new();
    for selector in [0, method::INIT_WITH_MIGRATION] {
        let original = m.init_call(selector);
        let plain = testing::envelope(
            m.shared.ids.packages.boosts,
            m.wallet.account_id(),
            &k1::boosts_salt(),
            &k1::boosts_init(&m.shared),
        );
        let metadata = common::event_fields(&[("wallet_key", EventValue::Data(OWNER.to_vec()))]);
        assert_eq!(&original.body[plain.len()..], metadata);
        let address = |body: &[u8]| {
            assert_eq!(&body[..284], &plain[..284]);
            assert_eq!(
                &body[288 + k1::boosts_salt().len()..plain.len()],
                &k1::boosts_init(&m.shared)
            );
            k1::account_id(
                &m.shared.ids.packages.boosts,
                &m.wallet.account_id(),
                &k1::boosts_salt(),
                &body[288 + k1::boosts_salt().len()..plain.len()],
            )
        };
        assert_eq!(address(&original.body), address(&plain));
        assert_eq!(address(&plain), m.boosts.account_id());
        let run = |c: &Call| {
            if selector == 0 {
                return testing::init::<Boosts>(c.clone());
            }
            let raw = Market::input_with_key_read(
                &[],
                c,
                true,
                Some(m.root),
                &[m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)],
            );
            Boosts::init(decode_message_input(&raw).unwrap())
        };
        let valid = run(&original);
        assert_eq!(valid.status_code, 0);
        assert_eq!(
            tests::state(&testing::state(&valid)).wallet_key,
            Some(OWNER)
        );
        let field = ("wallet_key", EventValue::Data(OWNER.to_vec()));
        for bad in [
            plain.clone(),
            tests::with_metadata(
                plain.clone(),
                &[("wallet_key", EventValue::Data(OWNER[..31].to_vec()))],
            ),
            tests::with_metadata(plain.clone(), &[field.clone(), field]),
        ] {
            let mut c = original.clone();
            c.body = bad;
            refused(run(&c), status::MALFORMED);
        }
    }
}

pub(super) fn waiting_child() -> MessageOutput {
    let mut c = tests::deploy_call(
        Caller::Internal(avm(tests::wallet())),
        &k1::boosts_init(&tests::shared()),
    );
    c.method = method::INIT_WITH_MIGRATION;
    let raw = Market::input_with_key_read(&[], &c, true, None, &[]);
    let init = Boosts::init(decode_message_input(&raw).unwrap());
    assert_eq!(init.status_code, 0);
    init
}

#[test]
fn the_child_mode_survives_the_native_upgrade_for_both_wallet_selectors() {
    let mut m = Market::new();
    m.shared = tests::shared();
    m.wallet = k1::wallet(&m.shared, &OWNER);
    m.root = k1::mining_root(&m.shared);
    m.boosts = k1::boosts(&m.shared, &m.wallet);
    let owner = Address::new([0x51; 32], [0x52; 32]);
    let id = tee_market_api::wallet_account::multisig_identity(owner, &OWNER, false);
    let code = k1::child_code_in_package(&m.shared.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let invalid = testing::init::<wallet::Wallet>(Call::new(
        avm(k1::wallet(&m.shared, &id)),
        Caller::External(tests::owner_wallet_signer(&OWNER)),
        method::WALLET_INIT_MULTISIG + 1,
        tee_market_api::wallet_account::multisig_deploy_body(
            &code, &m.shared, owner, &OWNER, false,
        )
        .unwrap(),
        NOW,
    ));
    assert_eq!(invalid.status_code, status::MALFORMED);
    assert!(invalid.outbound_intents.is_empty() && invalid.state_update.is_none());
    for selector in [0, method::INIT_WITH_MIGRATION] {
        let f = tests::owner_wallet_fixture(&m.shared, &OWNER, selector != 0, NOW);
        m.wallet = f.wallet;
        m.boosts = f.boosts;
        let deployed = f.init;
        let original = f.state;
        let [child] = deployed.outbound_intents.as_slice() else {
            panic!("one child")
        };
        assert_eq!(child.method_id, selector);
        assert_eq!(child.destination, avm(m.boosts));
        assert_eq!(
            child.extra,
            common::shell(tee_market_api::BOOSTS_DEPLOY_FUNDING)
        );
        let mut upgrade = Call::new(
            avm(m.wallet),
            Caller::External(f.signer),
            method::CODE_UPGRADE,
            tests::acug(9, 7),
            NOW,
        );
        upgrade.nonce = u64::from(NOW) * 1000 + 1;
        let updated = testing::call::<wallet::Wallet>(&original, upgrade);
        assert_eq!(updated.status_code, 0);
        assert!(updated.code_upgrade_intent.is_some() && updated.outbound_intents.is_empty());
        let wallet::Account::MultisigWallet(owner, authority) =
            wallet::Account::from_bytes(&testing::applied(&original, &updated)).unwrap()
        else {
            panic!("owner-mode migration fixture retains canonical authority");
        };
        assert_eq!(owner.migrate_boosts, selector != 0);
        assert_eq!(owner.key, f.id);
        assert_eq!(authority.operational_key, f.signer);
        let events = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
        let mut c = m.init_call(selector);
        c.body = child.body.clone();
        let data = Market::input_with_key_read(&[], &c, true, Some(m.root), &events);
        let init = Boosts::init(decode_message_input(&data).unwrap());
        let installed = testing::state(&init);
        let update = m.command(m.wallet, method::CODE_UPGRADE, tests::acug(9, 7), 0, 0);
        let effect = testing::call::<Boosts>(&installed, update);
        assert_eq!(effect.status_code, 0);
        assert!(effect.code_upgrade_intent.is_some());
        let saved = testing::applied(&installed, &effect);
        assert_eq!(saved, installed);
        let check = m.command(
            m.wallet,
            method::BOOSTS_MIGRATION_CHECK_KEY,
            common::abi_bytes(&[]),
            0,
            0,
        );
        let raw = Market::input_with_key_read(&saved, &check, false, Some(m.root), &events);
        let result = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(result.status_code, if selector == 0 { 1005 } else { 0 });
        assert!(result.outbound_intents.is_empty());
    }
}

#[test]
fn a_migration_constructor_at_the_last_route_unit_requires_the_whole_envelope() {
    let m = Market::new();
    let mut call = m.init_call(method::INIT_WITH_MIGRATION);
    let key_event = m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY);
    let minimum =
        ROOT_FEE + tee_market_api::ROOT_INITIAL_JOIN_ROUTE + tee_market_api::BOOSTS_INIT_ROUTE;
    for (funding, short, expected) in [
        (minimum, false, 0),
        (minimum - 1, false, 1007),
        (minimum, true, 1002),
    ] {
        call.balance[0].1 = funding;
        let mut c = call.clone();
        if short {
            c.body.pop();
        }
        let raw = Market::input_with_key_read(
            &[],
            &c,
            true,
            Some(m.root),
            std::slice::from_ref(&key_event),
        );
        let out = Boosts::init(decode_message_input(&raw).unwrap());
        if expected != 0 {
            refused(out, expected);
            continue;
        }
        assert_eq!(out.status_code, 0);
        let migration = tests::state(&testing::state(&out)).migration.unwrap();
        assert!(matches!(migration.phase, Phase::AwaitingData));
        assert_eq!(migration.key, Some(key(1)));
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(out.outbound_intents[0].method_id, method::ROOT_INITIAL_JOIN);
        assert_eq!(
            out.outbound_intents[0].fuel_fee_shells,
            tee_market_api::ROOT_INITIAL_JOIN_FUEL
        );
        assert_eq!(
            out.outbound_intents[0].extra,
            common::shell(ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE)
        );
    }
}

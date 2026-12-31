use super::*;
use common::avm;
use common::testing::{self, a, envelope, Call};
use tee_market_api::mamaboard::{pack_series, CHANCES_PPB, CHANCE_ONE, PRICES, SERIES_BYTES};

mod native_custody;
mod owner_sends;
mod passed_on;
mod purchase_receipts;

/// The test ids with the Boosts package of the wallet's literals (K1), so the
/// wallet's init accepts them.
pub(super) fn shared() -> tee_market_api::Shared {
    let mut ids = testing::ids();
    ids.packages.boosts = wallet::boosts_code().package_id;
    tee_market_api::k1::shared(&testing::DAPP, &ids)
}
use tee_market_api::{k1, Hash, StreamTerms, TapReward};

const NOW: u32 = 7_000;
const WALLET: u8 = 0x41;
const KEY: [u8; 32] = [7; 32];
const MODEL: [u8; 32] = [
    147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226, 242, 250,
    215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
];
pub(crate) const PROVIDER: [u8; 32] = [0x9d; 32];

pub(crate) fn wallet() -> Address {
    k1::wallet(&shared(), &KEY)
}

/// Canonical fresh owner-Wallet fixture: deployment is keyless, and only the
/// authenticated full owner address installs the deterministic test signer.
fn owner_wallet_identity(seed: &[u8; 32], migrate: bool) -> Hash {
    tee_market_api::wallet_account::multisig_identity(owner_wallet_admin(), seed, migrate)
}
fn owner_wallet_admin() -> Address {
    Address::new([0x51; 32], [0x52; 32])
}
pub(super) fn owner_wallet_signer(seed: &[u8; 32]) -> Hash {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}
pub(super) struct OwnerWalletFixture {
    pub(super) wallet: Address,
    pub(super) boosts: Address,
    pub(super) id: Hash,
    pub(super) signer: Hash,
    pub(super) init: MessageOutput,
    pub(super) set: MessageOutput,
    pub(super) state: Vec<u8>,
}
pub(super) fn owner_wallet_fixture(
    shared: &tee_market_api::Shared,
    seed: &[u8; 32],
    migrate: bool,
    time: u32,
) -> OwnerWalletFixture {
    let id = owner_wallet_identity(seed, migrate);
    let wallet = k1::wallet(shared, &id);
    let boosts = k1::boosts(shared, &wallet);
    let signer = owner_wallet_signer(seed);
    let code = k1::child_code_in_package(&shared.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let body = tee_market_api::wallet_account::multisig_deploy_body(
        &code,
        shared,
        owner_wallet_admin(),
        seed,
        migrate,
    )
    .unwrap();
    let init = testing::init::<wallet::Wallet>(Call::new(
        avm(wallet),
        Caller::External(signer),
        method::WALLET_INIT_MULTISIG,
        body,
        time,
    ));
    assert_eq!(init.status_code, 0);
    let raw = testing::state(&init);
    let mut install = Call::new(
        avm(wallet),
        Caller::Internal(avm(owner_wallet_admin())),
        method::WALLET_SET_OPERATIONAL_KEY,
        signer.to_body(),
        time,
    );
    install.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    let set = testing::call::<wallet::Wallet>(&raw, install);
    assert_eq!(set.status_code, 0);
    let state = testing::applied(&raw, &set);
    OwnerWalletFixture {
        wallet,
        boosts,
        id,
        signer,
        init,
        set,
        state,
    }
}
impl OwnerWalletFixture {
    fn credit_call(&self, mut c: Call) -> Call {
        c.to = avm(self.boosts);
        if c.from == Caller::Internal(avm(wallet())) {
            c.from = Caller::Internal(avm(self.wallet));
        }
        if c.method == method::BOOSTS_COUNTS {
            let mut a = BoostsCounts::from_body(&c.body).unwrap();
            a.wallet_key = self.id;
            c.body = a.to_body();
        } else if c.method == method::BOOSTS_PAID {
            let mut a = BoostsPaidArgs::from_body(&c.body).unwrap();
            a.wallet_key = self.id;
            c.body = a.to_body();
        }
        c
    }
    fn child_init(&self) -> MessageOutput {
        let child = &self.init.outbound_intents[0];
        let mut c = Call::new(
            child.destination,
            Caller::Internal(avm(self.wallet)),
            child.method_id,
            child.body.clone(),
            NOW,
        );
        c.balance = vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::BOOSTS_DEPLOY_FUNDING - tee_market_api::INIT_FEE,
        )];
        testing::init::<Boosts>(c)
    }
}
pub(crate) fn root() -> Address {
    k1::mining_root(&shared())
}

fn catalog() -> Address {
    k1::mamaboard_catalog(&shared())
}

fn fresh_root() -> mining_root::State {
    let shared = shared();
    let deployed = testing::init::<mining_root::MiningRoot>(Call::new(
        avm(root()),
        Caller::Internal(avm(k1::multisig(&shared))),
        0,
        envelope(
            shared.ids.packages.mining_root,
            shared.gosh,
            k1::MINING_ROOT_SALT,
            &k1::shared_init(&shared),
        ),
        NOW,
    ));
    let configured = testing::call::<mining_root::MiningRoot>(
        &testing::state(&deployed),
        Call::new(
            avm(root()),
            Caller::Internal(avm(k1::multisig(&shared))),
            method::ROOT_SET_PARAMS,
            tee_market_api::RewardConfig::genesis(NOW).to_body(),
            NOW,
        ),
    );
    assert_eq!(configured.status_code, 0);
    let mut root = legacy_root_fixture(&testing::state(&configured));
    root.votes.listed.push(mining_root::vote::Listed {
        endpoint: PROVIDER,
        admitted_epoch: 0,
        admitted_at: 0,
        removed: None,
    });
    // The `selected_code_id` of every test call.
    root.votes.boosts_codes = vec![mining_root::vote::BoostsCode {
        code: [8; 32],
        from_epoch: 0,
        from_time: 0,
    }];
    root
}

/// Explicit compatibility-mode fixture from a native initialized Root.
pub(super) fn legacy_root_fixture(configured: &[u8]) -> mining_root::State {
    // These historical compatibility fixtures deliberately use the legacy
    // Root state and its list/witness rules. With provider-aware defaults,
    // native Init creates PJ02 for the actual shared Boosts package. Decode
    // its original empty prefix and return the explicit legacy State fixture.
    // The dedicated fresh PJ02 rounding test below retains the native footer.
    let prefix = if configured
        .get(configured.len().saturating_sub(30)..)
        .is_some_and(|footer| footer.starts_with(b"PJ02"))
    {
        assert_eq!(&configured[configured.len() - 26..], &[0; 26]);
        &configured[..configured.len() - 30]
    } else {
        configured
    };
    mining_root::State::from_bytes(prefix).unwrap()
}

pub(crate) fn me() -> Address {
    k1::boosts(&shared(), &wallet())
}

pub(super) fn with_metadata(mut body: Vec<u8>, fields: &[(&str, EventValue)]) -> Vec<u8> {
    let meta = common::event_fields(fields);
    body[284..286].copy_from_slice(&(meta.len() as u16).to_le_bytes());
    body.extend_from_slice(&meta);
    body
}

pub(super) fn deploy_call(from: Caller, init: &[u8]) -> Call {
    let mut call = Call::new(
        avm(me()),
        from,
        0,
        with_metadata(
            envelope(
                shared().ids.packages.boosts,
                wallet().account_id(),
                &k1::boosts_salt(),
                init,
            ),
            &[("wallet_key", EventValue::Data(KEY.to_vec()))],
        ),
        NOW,
    );
    call.balance = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::BOOSTS_DEPLOY_FUNDING - tee_market_api::INIT_FEE,
    )];
    call
}

fn deploy_with(from: Caller, init: &[u8]) -> MessageOutput {
    testing::init::<Boosts>(deploy_call(from, init))
}

fn deploy_by(from: Caller) -> MessageOutput {
    deploy_with(from, &k1::boosts_init(&shared()))
}

// A current account after its constructor registration has been confirmed.
// In-flight constructor behavior is tested through native Init below.
pub(crate) fn fresh() -> Vec<u8> {
    let st = BoostsState {
        migration: None,
        wallet: wallet(),
        mining_root: root(),
        catalog: catalog(),
        offers: 0,
        deals: 0,
        since: 0,
        accrued: 0,
        credited_through: 0,
        balance: 0,
        level: 0,
        locked: 0,
        wallet_key: Some(KEY),
        root_level: Some(0),
        membership: Some(Membership {
            effective: Some(EffectiveLevel { epoch: 0, level: 0 }),
            ..Membership::default()
        }),
        epoch_start: 0,
        epoch_start_old: 0,
        taps: Vec::new(),
        old_taps: Vec::new(),
        taps_code: [0; 32],
        old_taps_code: [0; 32],
        purchases: Vec::new(),
        generation: 0,
        failure: None,
        votes: Vec::new(),
        pending_votes: Vec::new(),
        paid_out: 0,
    };
    [vec![ROLE_BOOSTS], st.to_bytes()].concat()
}

pub(crate) fn state(raw: &[u8]) -> BoostsState {
    assert_eq!(raw[0], ROLE_BOOSTS);
    BoostsState::from_bytes(&raw[1..]).unwrap()
}

fn from(who: Address, m: u64, body: Vec<u8>, time: u32) -> Call {
    let body =
        if m == method::BOOSTS_WITHDRAW && (body.is_empty() || body == common::abi_bytes(&[])) {
            KEY.to_body()
        } else {
            body
        };
    let mut body = if body.is_empty() {
        common::abi_bytes(&[])
    } else {
        body
    };
    if who == wallet() && tee_market_api::nonce_stamped_boosts_command(m) {
        body.extend_from_slice(&1u64.to_le_bytes());
    }
    Call::new(avm(me()), Caller::Internal(avm(who)), m, body, time)
}

fn ok(s: &[u8], mut c: Call) -> (Vec<u8>, MessageOutput) {
    let time = c.time;
    let to = c.to;
    let seq = c.seq_no;
    if c.method == method::BOOSTS_COUNTS && c.value.is_empty() {
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
        }
        if c.balance.is_empty() {
            // A funded Boosts holds the request money for its recorded work.
            c.balance = vec![(SHELL_CURRENCY_ID, 3 * tee_market_api::ROOT_CLAIM_FUNDING)];
        }
    }
    let mut out = call(s, c);
    let mut raw = testing::state(&out);
    // The root of these tests lists every endpoint: it answers an idle
    // request with the whole interval (its clipping is tested in mining_root).
    for idle in sent(&out, method::ROOT_IDLE)
        .iter()
        .map(|m| tee_market_api::Idle::from_body(&m.body).unwrap())
        .collect::<Vec<_>>()
    {
        let mut credit_call = from(
            root(),
            method::BOOSTS_IDLE_CREDIT,
            tee_market_api::IdleCredit {
                earned_from: idle.earned_from,
                earned_to: idle.earned_to,
            }
            .to_body(),
            time,
        );
        credit_call.to = to;
        let credit = call(&raw, credit_call);
        raw = testing::state(&credit);
        out.event_intents.extend(credit.event_intents);
    }
    for transition in sent(&out, method::ROOT_LEVEL_TRANSITION)
        .iter()
        .map(|effect| EpochLevelUpdate::from_body(&effect.body).unwrap().0)
        .collect::<Vec<_>>()
    {
        let reply = confirm_level(
            &raw,
            epoch_of(seq.into()) + EPOCH_BLOCKS,
            transition.new_level,
            seq,
            0,
        );
        raw = testing::applied(&raw, &reply);
        out.event_intents.extend(reply.event_intents);
    }
    (raw, out)
}

pub(crate) fn confirm_level(
    raw: &[u8],
    effective: u64,
    level: u8,
    seq: u32,
    status_code: u32,
) -> MessageOutput {
    let mut c = at(
        root(),
        method::ROOT_LEVEL_TRANSITION,
        if status_code == 0 {
            (effective, level).to_body()
        } else {
            Vec::new()
        },
        seq,
        RICH,
    );
    c.to = avm(k1::boosts(&shared(), &state(raw).wallet));
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: c.to,
        status_code,
    });
    let out = testing::call::<Boosts>(raw, c);
    assert_eq!(out.status_code, 0, "native membership result");
    out
}

fn refused(s: &[u8], c: Call) -> u32 {
    let out = call(s, c);
    assert!(
        out.state_update.is_none()
            && out.outbound_intents.is_empty()
            && out.event_intents.is_empty()
    );
    out.status_code
}

type Snapshot = (u64, Vec<u8>);
type CatalogRead = (Address, u64, Vec<Snapshot>);

// Certain-chance fixture for deterministic sequencing; v18 probability tests
// below use the actual default prices, chances and rollback entries.
fn initial_series(series: u8) -> Option<Series> {
    let first = usize::from(series - 1) * usize::from(SERIES_LEVELS);
    if first >= PRICES.len() {
        return None;
    }
    Some(core::array::from_fn(|i| {
        (PRICES[first + i] as u64, CHANCE_ONE, 0)
    }))
}

fn call(s: &[u8], c: Call) -> MessageOutput {
    #[cfg(feature = "provider-eligibility-prototype")]
    if c.method == method::BOOSTS_COUNTS
        && (c.from == Caller::Internal(avm(wallet()))
            || BoostsState::from_bytes(s.get(1..).unwrap_or_default())
                .is_ok_and(|st| c.from == Caller::Internal(avm(st.wallet))))
    {
        if let Ok(counts) = BoostsCounts::from_body(&c.body) {
            if counts.endpoint != [0; 32] && counts.earned_to > counts.earned_from {
                let (authority, proof) = complete_time_fixture(&c, counts.endpoint);
                let raw = raw_with_time_proof(
                    s,
                    &c,
                    authority,
                    &[proof],
                    false,
                    Some((root(), vec![code_approval_fixture(0)])),
                );
                return Boosts::process_message(decode_message_input(&raw).unwrap());
            }
        }
    }
    if c.method == method::BOOSTS_PAID && matches!(c.from, Caller::Internal(_)) {
        return with_reads(
            s,
            &c,
            &[(
                root(),
                tee_market_api::ROOT_REWARD_READY_CLASS,
                vec![(tee_market_api::ROOT_REWARD_READY_CLASS, Vec::new())],
            )],
        );
    }
    let request = (c.method == method::BOOSTS_BUY)
        .then(|| tee_market_api::BoostsBuyArgs::from_body(&c.body).ok())
        .flatten();
    let bounds = request.and_then(|b| {
        let last = b.expected_level.checked_add(b.levels)?;
        (last <= MAX_LEVEL).then(|| series_of(b.expected_level + 1)..=series_of(last))
    });
    let Some(series) = bounds else {
        return testing::call::<Boosts>(s, c);
    };
    let reads: Vec<_> = series
        .map(|series| {
            let class = series_class(series);
            let snapshots = initial_series(series)
                .map(|terms| vec![(class, pack_series(&terms).to_vec())])
                .unwrap_or_default();
            (catalog(), class, snapshots)
        })
        .collect();
    with_reads(s, &c, &reads)
}

fn with_reads(state: &[u8], c: &Call, reads: &[CatalogRead]) -> MessageOutput {
    if reads.is_empty() {
        return testing::call::<Boosts>(state, c.clone());
    }
    let raw = paid_bound_raw_with_reads(state, c, reads);
    Boosts::process_message(decode_message_input(&raw).unwrap())
}

fn paid_bound_raw_with_reads(state: &[u8], c: &Call, reads: &[CatalogRead]) -> Vec<u8> {
    #[cfg(feature = "provider-eligibility-prototype")]
    if c.method == method::BOOSTS_PAID
        && (c.from == Caller::Internal(avm(wallet()))
            || BoostsState::from_bytes(state.get(1..).unwrap_or_default())
                .is_ok_and(|st| c.from == Caller::Internal(avm(st.wallet))))
        && reads
            == [(
                root(),
                tee_market_api::ROOT_REWARD_READY_CLASS,
                vec![(tee_market_api::ROOT_REWARD_READY_CLASS, Vec::new())],
            )]
    {
        if let Some((c, provider)) = minute_paid_fixture(c) {
            let (authority, proof) = complete_time_fixture(&c, provider);
            return raw_with_time_proof(state, &c, authority, &[proof], true, None);
        }
    }
    let mut raw = testing::raw_input(state, c);
    let count = u8::try_from(reads.len()).unwrap();
    let mut requests = vec![count, 0, 0, 0];
    let mut replies = vec![count, 0, 0, 0];
    for (index, (source, class, snapshots)) in reads.iter().enumerate() {
        source.encode(&mut requests);
        class.encode(&mut requests);
        (index as u16).encode(&mut replies);
        (snapshots.len() as u16).encode(&mut replies);
        for (event_class, terms) in snapshots {
            let ready = *class == tee_market_api::ROOT_REWARD_READY_CLASS;
            let name = if ready {
                tee_market_api::event::ROOT_REWARD_READY
            } else {
                SERIES_EVENT
            };
            let fields = encode_event_fields(&[EventField {
                name: if ready { "configured" } else { "levels" }.into(),
                value: if ready {
                    EventValue::U64(1)
                } else {
                    EventValue::Data(terms.clone())
                },
            }])
            .unwrap();
            replies.extend_from_slice(&[0; 48]);
            event_class.encode(&mut replies);
            (name.len() as u16).encode(&mut replies);
            (if ready { 1u16 } else { 0u16 }).encode(&mut replies);
            (fields.len() as u32).encode(&mut replies);
            replies.extend_from_slice(name.as_bytes());
            if ready {
                64u16.encode(&mut replies);
                source.encode(&mut replies);
            }
            replies.extend_from_slice(&fields);
        }
    }
    let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
    let message_at = length_at + 4;
    let msg_len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
    raw[length_at..message_at].copy_from_slice(&(msg_len + requests.len() as u32).to_le_bytes());
    raw[message_at + 1] |= 8;
    let section_at = message_at + 176;
    raw.splice(section_at..section_at, requests);
    raw.truncate(raw.len() - 4);
    (replies.len() as u32).encode(&mut raw);
    raw.extend_from_slice(&replies);
    raw
}

#[test]
fn packed_calls_and_receive_reject_missing_or_mismatched_framing() {
    let s = fresh();
    let packed = BoostsCounts {
        offers: 1,
        deals: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: PROVIDER,
        wallet_key: KEY,
    };
    for body in [
        packed.to_bytes(),
        packed.to_body()[..3].to_vec(),
        [packed.to_body().as_slice(), &[0]].concat(),
    ] {
        assert_eq!(
            refused(
                &s,
                Call::new(
                    avm(me()),
                    Caller::Internal(avm(wallet())),
                    method::BOOSTS_COUNTS,
                    body,
                    NOW
                )
            ),
            status::MALFORMED
        );
    }
    for body in [
        Vec::new(),
        b"{}".to_vec(),
        common::abi_bytes(b"[]"),
        common::abi_bytes(br#"{"x":0}"#),
    ] {
        assert_eq!(
            refused(
                &s,
                Call::new(avm(me()), Caller::External(KEY), method::RECEIVE, body, NOW)
            ),
            status::MALFORMED
        );
    }
    let (_, out) = ok(
        &s,
        Call::new(
            avm(me()),
            Caller::External(KEY),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            NOW,
        ),
    );
    assert!(out.outbound_intents.is_empty());
}

/// A change of the wallet's counts: (offers, deals) steps.
type Change = (i64, i64);
const OFFER_ON: Change = (1, 0);
const OFFER_OFF: Change = (-1, 0);
const DEAL_ON: Change = (0, 1);
const DEAL_OFF: Change = (0, -1);

fn counts(offers: u32, deals: u32) -> Vec<u8> {
    BoostsCounts {
        offers,
        deals,
        earned_from: 0,
        earned_to: 0,
        endpoint: PROVIDER,
        wallet_key: KEY,
    }
    .to_body()
}

fn earned_counts(offers: u32, deals: u32, from: u64, to: u64) -> Vec<u8> {
    BoostsCounts {
        offers,
        deals,
        earned_from: from,
        earned_to: to,
        endpoint: PROVIDER,
        wallet_key: KEY,
    }
    .to_body()
}

/// The absolute counts a wallet sends after `c`, from the counts `s` holds.
fn counted(s: &[u8], c: Change) -> Vec<u8> {
    let st = state(s);
    let step = |n: u32, d: i64| u32::try_from((i64::from(n) + d).max(0)).unwrap();
    counts(step(st.offers, c.0), step(st.deals, c.1))
}

fn signal(s: &[u8], c: Change, time: u32, earned_from: Option<u32>) -> (Vec<u8>, MessageOutput) {
    let st = state(s);
    let step = |n: u32, d: i64| u32::try_from((i64::from(n) + d).max(0)).unwrap();
    let offers = step(st.offers, c.0);
    let deals = step(st.deals, c.1);
    let body = earned_from.map_or_else(
        || {
            if st.offers == 0 && c.0 > 0 {
                earned_counts(offers, deals, u64::from(time), u64::from(time))
            } else {
                counts(offers, deals)
            }
        },
        |start| earned_counts(offers, deals, start.into(), time.into()),
    );
    ok(s, from(wallet(), method::BOOSTS_COUNTS, body, time))
}

fn names(out: &MessageOutput) -> Vec<&str> {
    out.event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect()
}

#[test]
fn only_its_wallet_deploys_a_boosts_account() {
    let out = deploy_by(Caller::Internal(avm(wallet())));
    assert_eq!(out.status_code, 0);
    assert_eq!(out.event_intents[0].event_name, event::CREATED);
    // K1: the deployer is `{own dapp, own dapp}`, the wallet; a stranger,
    // another wallet, the GOSH multisig, the root or another account of the
    // wallet's DApp is refused without effects.
    let other_wallet = k1::wallet(&shared(), &[8; 32]);
    for who in [
        a(9),
        a(8),
        other_wallet,
        root(),
        Address::new(wallet().dapp_id(), [0x77; 32]),
        Address::new([0x77; 32], wallet().dapp_id()),
    ] {
        let out = deploy_by(Caller::Internal(avm(who)));
        assert_eq!(out.status_code, status::UNAUTHORIZED, "{who:?}");
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
    assert_eq!(state(&fresh()).level, 0);
}

#[test]
fn any_external_deploy_is_the_unused_copy_that_publishes_the_code() {
    let long = vec![0xee; 400];
    for init in [
        k1::boosts_init(&shared()),
        Vec::new(),
        vec![ROLE_PUBLICATION],
        long,
    ] {
        for key in [[WALLET; 32], KEY, wallet().account_id()] {
            let out = deploy_with(Caller::External(key), &init);
            assert_eq!(testing::state(&out), vec![ROLE_PUBLICATION]);
            assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
        }
    }
    // The copy takes nothing from its wallet.
    let copy = vec![ROLE_PUBLICATION];
    assert_eq!(
        refused(
            &copy,
            from(wallet(), method::BOOSTS_COUNTS, counts(1, 0), NOW)
        ),
        status::MALFORMED
    );
}

#[test]
fn boosts_init_carries_root_and_catalog_addresses() {
    let init = k1::boosts_init(&shared());
    assert_eq!(init, [root().0, catalog().0].concat());
    let st = state(&fresh());
    assert_eq!((st.wallet, st.mining_root), (wallet(), root()));
    assert_eq!(st.catalog, catalog());
    for bad in [&init[1..], &[init.as_slice(), &[0]].concat()[..], &[][..]] {
        assert_eq!(
            deploy_with(Caller::Internal(avm(wallet())), bad).status_code,
            status::MALFORMED
        );
    }
    // In another DApp the wallet is not the first contract.
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(wallet())),
        0xd3,
        envelope(
            shared().ids.packages.boosts,
            wallet().account_id(),
            &k1::boosts_salt(),
            &init,
        ),
        NOW,
    );
    c.to.dapp_id[0] ^= 1;
    assert_eq!(
        testing::init::<Boosts>(c.clone()).status_code,
        status::UNAUTHORIZED
    );
    // A deploy on an existing state is malformed.
    c.to = avm(me());
    assert_eq!(
        testing::init_on::<Boosts>(&fresh(), c).status_code,
        status::MALFORMED
    );
}

#[test]
fn verified_idle_intervals_credit_once_and_ignore_stale_counters() {
    let s = fresh();
    let (s, out) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(9, 0, 100, 160),
            200,
        ),
    );
    assert_eq!(state(&s).balance, 60);
    assert!(names(&out).contains(&event::CREDITED));
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, 100, 160),
            210,
        ),
    );
    assert_eq!(state(&s).balance, 60);
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, 160, 190),
            220,
        ),
    );
    assert_eq!(state(&s).balance, 90);
}

#[test]
fn verified_idle_interval_clamps_to_chain_time_and_watermark_is_monotonic() {
    let s = fresh();
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 100, 10_000),
            200,
        ),
    );
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        // A report extending beyond authenticated historical coverage is
        // insufficient; never synthesize future Root witness time.
        assert_eq!((state(&s).balance, state(&s).credited_through), (0, 0));
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 100, 200),
            200,
        ),
    );
    assert_eq!(state(&s).balance, 100);
    assert_eq!(state(&s).credited_through, 200);
    let (s, _) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 150, 180),
            220,
        ),
    );
    assert_eq!(state(&s).balance, 100);
    assert_eq!(state(&s).credited_through, 200);
}

#[test]
fn overlapping_root_clips_do_not_credit_idle_seconds_twice() {
    let mut root_state = fresh_root();
    root_state.votes.listed = vec![
        mining_root::vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 0,
            admitted_at: NOW + 5,
            removed: Some((1_000, NOW + 25)),
        },
        mining_root::vote::Listed {
            endpoint: PROVIDER,
            admitted_epoch: 1_000,
            admitted_at: NOW + 40,
            removed: None,
        },
    ];
    let root_state = root_state.to_bytes();
    let now = NOW + 100;
    let mut s = fresh();
    for (from_s, to_s, expected) in [
        (NOW + 10, NOW + 65, [(15, NOW + 25, 15), (40, NOW + 65, 25)]),
        (NOW + 5, NOW + 90, [(40, NOW + 65, 0), (65, NOW + 90, 25)]),
        (NOW + 5, NOW + 90, [(65, NOW + 90, 0), (65, NOW + 90, 0)]),
    ] {
        let mut idle = Call::new(
            avm(root()),
            Caller::Internal(avm(me())),
            method::ROOT_IDLE,
            tee_market_api::Idle {
                wallet_key: KEY,
                endpoint: PROVIDER,
                earned_from: from_s.into(),
                earned_to: to_s.into(),
                code: [8; 32],
            }
            .to_body(),
            now,
        );
        idle.seq_no = 1_001;
        idle.value = vec![(
            SHELL_CURRENCY_ID,
            2 * tee_market_api::ROOT_IDLE_REPLY_FUNDING,
        )];
        let replies = testing::call::<mining_root::MiningRoot>(&root_state, idle);
        assert_eq!(replies.status_code, 0);
        assert_eq!(replies.outbound_intents.len(), expected.len());
        for (reply, (balance, through, seconds)) in
            replies.outbound_intents.into_iter().zip(expected)
        {
            assert_eq!(reply.destination, avm(me()));
            assert_eq!(reply.method_id, method::BOOSTS_IDLE_CREDIT);
            let (next, out) = ok(&s, from(root(), reply.method_id, reply.body, now));
            let credited = out
                .event_intents
                .iter()
                .find(|e| e.event_name == event::CREDITED);
            assert_eq!(
                credited.and_then(|e| testing::field(e, "seconds")),
                (seconds > 0).then_some(seconds)
            );
            assert_eq!(
                (state(&next).balance, state(&next).credited_through),
                (balance, u64::from(through))
            );
            s = next;
        }
    }
}

#[test]
fn inverted_verified_interval_credits_zero_without_advancing_watermark() {
    let s = fresh();
    let (s, out) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 200, 100),
            300,
        ),
    );
    assert_eq!(state(&s).balance, 0);
    assert_eq!(state(&s).credited_through, 0);
    assert!(!names(&out).contains(&event::CREDITED));
}

#[test]
fn one_boost_per_second_while_an_offer_stands_and_no_deal_is_open() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_ON, NOW + 10, Some(NOW));
    assert_eq!((state(&s).accrued, state(&s).balance), (0, 10));
    let (s, _) = signal(&s, DEAL_ON, NOW + 30, Some(NOW + 10));
    assert_eq!((state(&s).accrued, state(&s).balance), (0, 30));
    let (s, _) = signal(&s, DEAL_OFF, NOW + 100, None);
    assert_eq!(
        (state(&s).accrued, state(&s).balance),
        (0, 30),
        "no Boosts while a deal is open"
    );
    let (s, out) = ok(
        &s,
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, u64::from(NOW + 100), u64::from(NOW + 150)),
            NOW + 150,
        ),
    );
    assert_eq!((state(&s).balance, state(&s).level), (80, 0));
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        assert_eq!(names(&out), [event::COUNTERS, event::CREDITED]);
        assert_eq!(testing::field(&out.event_intents[1], "seconds"), Some(50));
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        assert_eq!(names(&out), [event::CREDITED, event::COUNTERS]);
        assert_eq!(testing::field(&out.event_intents[0], "seconds"), Some(50));
    }
    let (s, _) = signal(&s, OFFER_OFF, NOW + 500, None);
    let st = state(&s);
    assert_eq!((st.offers, st.accrued, st.balance), (0, 0, 80));
    let (s, _) = signal(&s, OFFER_OFF, NOW + 900, None);
    assert_eq!(state(&s).balance, 80, "nothing accrues without an offer");
}

#[test]
fn the_counts_are_absolute_so_a_later_signal_repairs_a_missed_one() {
    // Review 24.11: the runtime runs no message of a Boosts in rent debt, so
    // the wallet sends its own counts whole instead of +1/-1 steps.
    let send = |s: &[u8], offers, deals, time| {
        ok(
            s,
            from(wallet(), method::BOOSTS_COUNTS, counts(offers, deals), time),
        )
    };
    let (s, _) = send(&fresh(), 2, 0, NOW);
    // The wallet's "deal opened" (2, 1) never ran; its "offer withdrawn"
    // carries the deal too.
    let (s, out) = send(&s, 1, 1, NOW + 40);
    let st = state(&s);
    assert_eq!((st.offers, st.deals, st.balance), (1, 1, 0));
    assert_eq!(testing::field(&out.event_intents[0], "deals"), Some(1));
    let (s, out) = send(&s, 1, 1, NOW + 100);
    assert_eq!(names(&out), [event::COUNTERS]);
    let st = state(&s);
    assert_eq!((st.offers, st.deals, st.balance), (1, 1, 0));
    let (s, _) = send(&s, 1, 0, NOW + 200);
    let (s, _) = send(&s, 1, 0, NOW + 260);
    assert_eq!(state(&s).balance, 0);
}

#[test]
fn purchases_spend_exactly_the_requested_levels_before_series_iv() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 17_500, Some(NOW));
    let (s, out) = purchase(&s, 2, NOW + 17_500, 1);
    assert_eq!((state(&s).level, state(&s).balance), (2, 15_000));
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    for (field, value) in [
        ("level_before", 0),
        ("level_after", 2),
        ("price", 2500),
        ("root_sent", 1),
    ] {
        assert_eq!(testing::field(e, field), Some(value));
    }
    let (s, _) = purchase(&s, 3, NOW + 17_500, 1);
    assert_eq!((state(&s).level, state(&s).balance), (5, 0));
    let (s, _) = signal(&s, OFFER_ON, NOW + 20_000, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 20_000 + 14_410_000, Some(NOW + 20_000));
    let (s, _) = purchase(&s, 67, NOW + 20_000 + 14_410_000, 1);
    assert_eq!((state(&s).level, state(&s).balance), (72, 17_500));
    let mut c = buy_at(72, 1, NOW, 1);
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_ATTACHMENT)];
    assert_eq!(refused(&s, c), status::NOT_COVERED);
}

#[test]
fn counters_never_authorize_boosts_accrual() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, out) = ok(
        &s,
        from(wallet(), method::BOOSTS_COUNTS, counts(0, 0), NOW + 20_000),
    );
    assert_eq!((state(&s).level, state(&s).balance), (0, 0));
    assert!(!names(&out).contains(&event::LEVEL));
    assert!(out.outbound_intents.is_empty());
}

#[test]
fn the_v18_catalog_preserves_the_first_72_levels() {
    assert_eq!(PRICES[..72].iter().sum::<u128>(), 14_410_000);
    assert_eq!(PRICES[72..].iter().sum::<u128>(), 185_600_800);
    assert_eq!(PRICES.iter().sum::<u128>(), 200_010_800);
}

pub(crate) const RICH: u128 = 10_000_000_000_000;

fn terms(seller: Address) -> StreamTerms {
    StreamTerms {
        flags: 0,
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        buyer_wallet: k1::wallet(&shared(), &[3; 32]),
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: tee_market_api::Seller {
            wallet: seller,
            provider: b"openrouter".to_vec(),
            miner_pubkey: [9; 32],
            tls_spki_sha256: [8; 32],
            rates: tee_market_api::Rates::from_chat(vec![tee_market_api::RateRow {
                up_to: 4_096,
                prices: tee_market_api::Prices {
                    input: 2_000_000,
                    cached: 500_000,
                    write_short: 2_000_000,
                    write_long: 2_000_000,
                    output: 8_000_000,
                },
            }]),
        },
        commission_bp: 50,
        deal_money: 50_000_000,
        handover_backing: 50_000_000,
        covered: None,
        protected: None,
    }
}

fn stream(counter: u64) -> Address {
    let book = k1::book(
        &shared(),
        &tee_market_api::ModelName::new(b"model").unwrap(),
        0,
    );
    k1::stream(
        &book,
        &testing::stream_code().package_id,
        counter,
        &terms(wallet()),
    )
}

fn delivery_body(counter: u64, amount: u128) -> Vec<u8> {
    BoostsPaidArgs {
        stream: stream(counter),
        model_hash: MODEL,
        wallet_key: KEY,
        totals: tee_market_api::EpochTotals {
            epoch: 23,
            input: 1_000,
            cached: 100,
            output: 200,
            amount,
            commission: 7,
            paid_n: 2,
            refused_n: 1,
        },
        provider_id: PROVIDER,
    }
    .to_body()
}

fn at(who: Address, m: u64, body: Vec<u8>, seq: u32, balance: u128) -> Call {
    let mut c = from(who, m, body, NOW);
    c.seq_no = seq;
    c.balance = vec![(2, balance)];
    c
}

/// One stream's work of one small mining epoch, forwarded by the wallet at
/// block `seq`.
pub(super) fn deliver(s: &[u8], counter: u64, amount: u128, seq: u32) -> (Vec<u8>, MessageOutput) {
    ok(
        s,
        at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(counter, amount),
            seq,
            RICH,
        ),
    )
}

fn reply(epoch: u64, portions: u16, nackl: u128) -> Call {
    let mut c = from(
        root(),
        method::BOOSTS_NACKL,
        NacklReply { epoch, portions }.to_body(),
        NOW,
    );
    if nackl > 0 {
        c.value = vec![(NACKL_CURRENCY_ID, nackl)];
    }
    c
}

fn get_reward(s: &[u8], seq: u32) -> (Vec<u8>, MessageOutput) {
    ok(
        s,
        at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), seq, RICH),
    )
}

fn sent(out: &MessageOutput, m: u64) -> Vec<&OutboundIntent> {
    out.outbound_intents
        .iter()
        .filter(|o| o.method_id == m)
        .collect()
}

fn requests(out: &MessageOutput) -> Vec<TapReward> {
    requests_to(out, root())
}

fn requests_to(out: &MessageOutput, destination: Address) -> Vec<TapReward> {
    out.outbound_intents
        .iter()
        .enumerate()
        .filter(|(_, o)| o.method_id == method::ROOT_TAP_REWARD)
        .map(|(index, o)| {
            assert_eq!(o.destination, avm(destination));
            let claim = TapReward::from_body(&o.body).unwrap();
            let levels = claim
                .portions
                .iter()
                .fold(0u128, |mask, p| mask | (1u128 << p.level));
            assert_eq!(
                o.fuel_fee_shells,
                tee_market_api::root_claim_fuel(claim.portions.len(), levels.count_ones())
            );
            assert_eq!(
                o.extra[0].amount,
                tee_market_api::ROOT_CREDIT_REPLY_FUNDING,
                "funds the NACKL route"
            );
            assert!(out.callback_intents.iter().any(|c| {
                c.outbound_index == index as u32 && c.handler_method_id == method::ROOT_TAP_REWARD
            }));
            claim
        })
        .collect()
}

fn amounts(taps: &[Work]) -> Vec<(u8, u128)> {
    taps.iter().map(|w| (w.level, w.amount)).collect()
}

#[test]
fn only_the_wallet_signals_and_delivers_and_only_the_root_pays() {
    let s = fresh();
    for m in [
        method::BOOSTS_COUNTS,
        method::BOOSTS_WITHDRAW,
        method::BOOSTS_GET_REWARD,
    ] {
        assert_eq!(
            refused(&s, from(a(9), m, Vec::new(), NOW)),
            status::UNAUTHORIZED
        );
        assert_eq!(
            refused(&s, from(root(), m, Vec::new(), NOW)),
            status::UNAUTHORIZED
        );
    }
    let mut c = reply(1_000, 1, 5);
    c.from = Caller::Internal(avm(wallet()));
    assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    assert_eq!(
        refused(&s, from(wallet(), method::BOOSTS_COUNTS, vec![1], NOW)),
        status::MALFORMED
    );
    assert_eq!(
        refused(
            &s,
            from(
                wallet(),
                method::BOOSTS_COUNTS,
                [counts(1, 0), vec![0]].concat(),
                NOW
            )
        ),
        status::MALFORMED
    );
    // Owner decision 23.11: a delivery is taken only from this Boosts' own
    // wallet, which authenticated the stream and paid the rent; the stream
    // itself, another stream, the root or a stranger cannot deliver.
    let good = delivery_body(1, 5);
    let other = k1::wallet(&shared(), &[8; 32]);
    for who in [stream(1), stream(2), root(), a(9), other] {
        assert_eq!(
            refused(&s, at(who, method::BOOSTS_PAID, good.clone(), 10, RICH)),
            status::UNAUTHORIZED
        );
    }
    assert_eq!(
        refused(
            &s,
            at(wallet(), method::BOOSTS_PAID, delivery_body(1, 0), 10, RICH)
        ),
        status::MALFORMED
    );
}

#[test]
fn the_legacy_report_and_claim_path_is_gone() {
    let (s, _) = deliver(&fresh(), 1, 1, 10);
    for name in ["boosts.report", "boosts.reported", "boosts.claim"] {
        let id = u64::from_le_bytes(
            tee_market_api::blake3::hash(name.as_bytes())[..8]
                .try_into()
                .unwrap(),
        );
        for (who, code) in [
            (wallet(), status::MALFORMED),
            (root(), status::UNAUTHORIZED),
        ] {
            assert_eq!(
                refused(&s, at(who, id, (0u64, [7u8; 32]).to_bytes(), 9_000, RICH)),
                code,
                "{name}"
            );
        }
    }
}

#[test]
fn each_delivery_is_a_separate_portion_tapped_at_once() {
    let s = installed(0, PRICES[0] + PRICES[1]);
    let (s, out) = deliver(&s, 1, 70, 2_100);
    assert_eq!(names(&out), [event::PAID]);
    let paid = &out.event_intents[0];
    // The only topic is the Boosts itself; the stream is a field.
    assert_eq!(paid.topics.len(), 1);
    assert!(out.event_intents.iter().all(|e| e.topics == paid.topics));
    assert_eq!(
        testing::fields(paid)
            .into_iter()
            .find(|f| f.0 == "stream")
            .map(|f| f.1.len()),
        Some(64)
    );
    for (f, v) in [
        ("amount", 70),
        ("mining_epoch", 23),
        ("input", 1_000),
        ("cached", 100),
        ("output", 200),
        ("commission", 7),
        ("paid_n", 2),
        ("refused_n", 1),
    ] {
        assert_eq!(testing::field(paid, f), Some(v), "{f}");
    }
    assert_eq!(testing::field(paid, "epoch"), None);
    assert_eq!(testing::field(paid, "level"), None);
    let taps = sent(&out, method::ROOT_GET_TAP);
    assert_eq!(taps.len(), 1);
    assert_eq!(taps[0].destination, avm(root()));
    assert_eq!(taps[0].fuel_fee_shells, tee_market_api::ROOT_GET_TAP_FUEL);
    // TVM getTap: work, epoch_start = seq - seq mod 1000, current level.
    assert_eq!(
        TapInput::from_body(&taps[0].body).unwrap(),
        TapInput {
            amount: 70,
            epoch: 2_000,
            level: 0,
            wallet_key: KEY,
            provider: PROVIDER,
            code: [8; 32],
        }
    );
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    assert_eq!(state(&s).wallet_key, Some(KEY));
    // Another deal's stream, same epoch: a separate portion.
    let (s, out) = deliver(&s, 2, 30, 2_999);
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, out) = {
        let mut c = at(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(0, 0, u64::from(NOW), u64::from(NOW + 2_501)),
            2_100,
            RICH,
        );
        c.time = NOW + 2_501;
        ok(&s, c)
    };
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    let (s, out) = purchase(&s, 2, NOW + 2_501, 2_100);
    let moved = sent(&out, method::ROOT_LEVEL_TRANSITION);
    let m = EpochLevelUpdate::from_body(&moved[0].body).unwrap().0;
    assert_eq!((m.join, m.old_level, m.new_level), (false, 0, 2));
    let (s, _) = deliver(&s, 1, 5, 2_100);
    let st = state(&s);
    assert_eq!(st.epoch_start, 2_000);
    assert_eq!(amounts(&st.taps), [(0, 70), (0, 30), (0, 5)]);
    assert!(st.old_taps.is_empty());
}

#[test]
fn a_finished_epoch_is_requested_automatically_and_deleted_at_once() {
    let s = installed(0, 0);
    let (s, _) = deliver(&s, 1, 3, 1_100);
    let (s, _) = deliver(&s, 2, 5, 1_900);
    // The first action of epoch 2000 shifts epoch 1000 into the previous
    // slot; it is not finished yet (TVM: `_epochStartOld + 1000 < current`).
    let (s, out) = deliver(&s, 1, 4, 2_100);
    assert!(requests(&out).is_empty());
    let st = state(&s);
    assert_eq!((st.epoch_start_old, st.epoch_start), (1_000, 2_000));
    assert_eq!(amounts(&st.old_taps), [(0, 3), (0, 5)]);
    assert_eq!(amounts(&st.taps), [(0, 4)]);
    // Any later action in epoch 3000 sends it, here an offer signal: fire and
    // forget, the portions are gone before any answer.
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_COUNTS,
            counted(&s, OFFER_ON),
            3_000,
            RICH,
        ),
    );
    let r = requests(&out);
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].epoch, r[0].wallet_key), (1_000, KEY));
    assert_eq!(
        r[0].portions
            .iter()
            .map(|p| (p.epoch, p.level, p.amount))
            .collect::<Vec<_>>(),
        [(1_000, 0, 3), (1_000, 0, 5)]
    );
    let claim = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::CLAIM)
        .unwrap();
    assert_eq!(testing::field(claim, "amount"), Some(8));
    assert_eq!(testing::field(claim, "portions"), Some(2));
    let st = state(&s);
    assert_eq!((st.epoch_start_old, st.epoch_start), (2_000, 3_000));
    assert_eq!(amounts(&st.old_taps), [(0, 4)]);
    assert!(st.taps.is_empty());
    // Nothing can send epoch 1000 again: not the owner, not a delivery, not
    // the root's NACKL.
    let (s, out) = get_reward(&s, 3_500);
    assert!(requests(&out).is_empty());
    let (s, out) = deliver(&s, 1, 1, 3_999);
    assert!(requests(&out).is_empty());
    let (s, out) = ok(&s, reply(1_000, 2, 900));
    assert!(requests(&out).is_empty());
    assert_eq!(state(&s).locked, 900);
    // Epoch 2000 goes on the first action of epoch 4000 (the owner's
    // harmless TVM `getReward`), exactly once.
    let (s, out) = get_reward(&s, 4_000);
    let r = requests(&out);
    assert_eq!((r.len(), r[0].epoch), (1, 2_000));
    let (_, out) = get_reward(&s, 4_001);
    assert!(requests(&out).is_empty());
}

#[test]
fn a_long_pause_sends_the_old_epoch_once_and_drops_nothing() {
    let (s, _) = deliver(&installed(0, 0), 1, 3, 1_100);
    // Many epochs later: the current work shifts and is requested in the
    // same call (TVM `_updateEpoch` then `_sendTapReward`).
    let (s, out) = deliver(&s, 1, 9, 9_500);
    let r = requests(&out);
    assert_eq!((r.len(), r[0].epoch, r[0].portions.len()), (1, 1_000, 1));
    let st = state(&s);
    assert_eq!((st.epoch_start_old, st.epoch_start), (1_000, 9_000));
    assert!(st.old_taps.is_empty());
    assert_eq!(amounts(&st.taps), [(0, 9)]);
    assert!(!names(&out).contains(&event::DROPPED));
}

#[test]
fn the_root_pays_in_nackl_that_is_locked() {
    let (s, out) = ok(&fresh(), reply(1_000, 3, 777));
    assert_eq!(state(&s).locked, 777);
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, event::NACKL);
    assert_eq!(testing::field(e, "portions"), Some(3));
    let mut c = reply(1_000, 3, 1);
    c.value.push((2, 1));
    assert_eq!(refused(&s, c), status::MALFORMED);
}

#[test]
fn without_shell_for_a_route_the_portion_or_the_request_is_dropped() {
    let s = fresh();
    assert_eq!((state(&s).level, state(&s).root_level), (0, Some(0)));
    let (s, out) = ok(
        &s,
        at(wallet(), method::BOOSTS_PAID, delivery_body(1, 1), 10, 0),
    );
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::DROPPED]);
    assert_eq!(
        testing::field(&out.event_intents[0], "reason"),
        Some(dropped::NO_ROUTE.into())
    );
    assert!(state(&s).taps.is_empty());
    // A finished epoch that cannot be requested is reported and deleted.
    let (s, _) = deliver(&s, 1, 6, 1_100);
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            3_000,
            tee_market_api::BOOSTS_IDLE_FUNDING,
        ),
    );
    assert!(requests(&out).is_empty());
    let d = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::DROPPED)
        .unwrap();
    assert_eq!(testing::field(d, "reason"), Some(dropped::NO_ROUTE.into()));
    assert_eq!(testing::field(d, "amount"), Some(6));
    assert_eq!(state(&s).portions(), 0);
}

#[test]
fn reward_claim_refusals_are_observable_without_reopening_the_claim() {
    let (raw, _) = deliver(&installed(0, 0), 1, 6, 1_100);
    let (raw, claimed) = ok(
        &raw,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            3_000,
            tee_market_api::ROOT_CLAIM_FUNDING,
        ),
    );
    assert_eq!(requests(&claimed).len(), 1);
    assert_eq!(state(&raw).portions(), 0);
    for (from, code, cause) in [
        (root(), status::NOT_COVERED, me()),
        (root(), 0, me()),
        (wallet(), status::NOT_COVERED, me()),
        (root(), status::NOT_COVERED, wallet()),
    ] {
        let mut c = at(from, method::ROOT_TAP_REWARD, Vec::new(), 3_001, RICH);
        c.body.clear();
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [1; 32],
            cause_address: avm(cause),
            status_code: code,
        });
        c.mode = StateOutputMode::DataPatchList;
        let out = testing::call::<Boosts>(&raw, c);
        assert_eq!(testing::applied(&raw, &out), raw);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        if from == root() && code != 0 && cause == me() {
            assert_eq!(names(&out), ["tee.call.failed"]);
            let event = &out.event_intents[0];
            assert_eq!(testing::event_size(event), 172);
            assert_eq!(event.topics, [me().0.to_vec()]);
            assert_eq!(
                testing::field(event, "nonce"),
                Some(method::ROOT_TAP_REWARD.into())
            );
            assert_eq!(testing::field(event, "status"), Some(code.into()));
            assert_eq!(testing::fields(event)[2].1, root().0);
        } else {
            assert!(out.event_intents.is_empty());
        }
    }
}

#[test]
fn an_epoch_holds_the_bounded_portion_count_and_reports_a_full_drop() {
    let mut st = state(&fresh());
    st.wallet_key = Some(KEY);
    st.root_level = Some(0);
    st.membership = Some(Membership {
        effective: Some(EffectiveLevel { epoch: 0, level: 0 }),
        ..Membership::default()
    });
    st.epoch_start = 9_000;
    st.epoch_start_old = 8_000;
    let full = vec![
        Work {
            level: 3,
            amount: u128::MAX,
            provider: PROVIDER,
        };
        MAX_EPOCH_PORTIONS
    ];
    st.taps = full.clone();
    st.old_taps = full;
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(
        raw.len(),
        287 - 38 + 64 + 1 + 4 + 1 + 2 * 49 * MAX_EPOCH_PORTIONS + 8 + 48,
        "the largest state stays far below the arena"
    );
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 1),
        9_500,
        RICH,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = call(&raw, c);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::DROPPED]);
    assert_eq!(
        testing::field(&out.event_intents[0], "reason"),
        Some(dropped::FULL.into())
    );
    // A full epoch is requested in one message within the body limit.
    let mut c = at(
        wallet(),
        method::BOOSTS_GET_REWARD,
        Vec::new(),
        10_000,
        RICH,
    );
    c.mode = StateOutputMode::DataPatchList;
    let out = testing::call::<Boosts>(&raw, c);
    let raw = testing::applied(&raw, &out);
    let r = requests(&out);
    assert_eq!(r[0].portions.len(), MAX_EPOCH_PORTIONS);
    assert!(sent(&out, method::ROOT_TAP_REWARD)[0].body.len() < 65_536);
    assert_eq!(state(&raw).portions(), MAX_EPOCH_PORTIONS);
    let mut over = raw.clone();
    let at_len = raw.len() - 48 - 8 - 69 - 2 - 49 * MAX_EPOCH_PORTIONS - 2;
    over[at_len..at_len + 2].copy_from_slice(&((MAX_EPOCH_PORTIONS + 1) as u16).to_le_bytes());
    assert!(BoostsState::from_bytes(&over[1..]).is_err());
    // Sustained load never holds more than two epochs.
    let mut s = fresh();
    for e in 1..20u32 {
        for k in 0..50 {
            s = deliver(&s, 1, 1, e * 1_000 + k).0;
        }
        assert!(state(&s).portions() <= 100);
    }
}

#[test]
fn the_fixed_state_fits_the_rent_bound() {
    let mut st = state(&fresh());
    st.generation = u32::MAX;
    st.wallet_key = Some([7; 32]);
    st.root_level = Some(1);
    st.membership = Some(Membership {
        previous: Some(EffectiveLevel { epoch: 0, level: 0 }),
        effective: Some(EffectiveLevel {
            epoch: 1000,
            level: 1,
        }),
        pending: Some(PendingLevel {
            initial_join: false,
            sent_epoch: 1000,
            level: 2,
            unlocked: 0,
            imported: 0,
        }),
        unlocked: 0,
        imported: 0,
    });
    assert_eq!(st.membership.as_ref().unwrap().to_bytes().len() + 4, 98);
    st.failure = Some(FailedAttempt {
        generation: 0,
        receipt: PurchaseReceipt {
            before: 72,
            root_sent: true,
            balance: 1,
            price: 1,
        },
        reset: 72,
    });
    st.pending_votes.push(PendingVote {
        callback_id: 1,
        record: VoteRecord {
            id: 1,
            proposal: root(),
            choice: CHOICE_YES,
            locked: 1,
            free: 0,
        },
        reclaim: false,
    });
    // Both epochs hold work recorded by one code, which is kept with it.
    st.taps = vec![Work::default()];
    st.old_taps = vec![Work::default()];
    st.taps_code = [8; 32];
    st.old_taps_code = [9; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(
        raw.len() as u128 + 113
            - (VoteRecord::BYTES as u128 + 1 + 8)
            - 2 * tee_market_api::BOOSTS_PORTION_BYTES,
        tee_market_api::BOOSTS_RENT_BYTES
    );
    st.taps.push(Work::default());
    let mut more = vec![ROLE_BOOSTS];
    st.encode(&mut more);
    assert_eq!(
        (more.len() - raw.len()) as u128,
        tee_market_api::BOOSTS_PORTION_BYTES
    );
}

#[test]
fn withdrawal_returns_only_nackl_and_keeps_shell_except_actual_reset_costs() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 3_000, Some(NOW));
    let (s, _) = purchase(&s, 2, NOW + 3_000, 10);
    let (s, _) = deliver(&s, 1, 1, 10);
    assert_eq!(state(&s).root_level, Some(2));
    let (s, _) = ok(&s, reply(0, 1, 900));
    let before = state(&s);
    assert_eq!((before.level, before.balance, before.locked), (2, 500, 900));
    // One nonempty epoch keeps exactly one already funded reward request.
    let claim_funding = tee_market_api::root_claim_funding(1, 1);
    let balance = claim_funding + 5 * BOOSTS_ROUTE + ROOT_FEE;
    let (s, out) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, balance),
    );
    let after = state(&s);
    assert_eq!((after.level, after.balance, after.locked), (0, 500, 0));
    assert_eq!(after.root_level, Some(0));
    assert_eq!(after.generation, before.generation + 1);
    let m = EpochLevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body)
        .unwrap()
        .0;
    assert_eq!((m.join, m.old_level, m.new_level), (false, 2, 0));
    let o = sent(&out, method::RECEIVE)[0];
    assert_eq!(o.destination, avm(wallet()));
    let back: Vec<_> = o.extra.iter().map(|c| (c.currency_id, c.amount)).collect();
    // All SHELL stays except the actual root reset; the owner gets only NACKL.
    assert_eq!(back, [(NACKL_CURRENCY_ID, 900)]);
    let shell_debit: u128 = out
        .outbound_intents
        .iter()
        .map(|m| {
            m.extra
                .iter()
                .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
                .map(|v| v.amount)
                .sum::<u128>()
                + if m.destination.dapp_id == avm(wallet()).dapp_id {
                    0
                } else {
                    BOOSTS_ROUTE
                }
        })
        .sum();
    assert_eq!(shell_debit, BOOSTS_ROUTE + ROOT_FEE);
    assert_eq!(balance - shell_debit, claim_funding + 4 * BOOSTS_ROUTE);
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        method::ROOT_LEVEL_TRANSITION
    );
    let w = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::WITHDRAWN)
        .unwrap();
    assert_eq!(testing::field(w, "level_before"), Some(2));
    assert_eq!(testing::field(w, "shell"), Some(0));
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_WITHDRAW,
            Vec::new(),
            12,
            claim_funding,
        ),
    );
    assert!(out.outbound_intents.is_empty());
    assert_eq!(state(&s).locked, 0);
    assert_eq!(state(&s).generation, before.generation + 2);
}

#[test]
fn every_event_has_sorted_fields_within_500_bytes() {
    let s = installed(0, 0);
    let (s, a1) = signal(&s, OFFER_ON, NOW, None);
    let (s, a2) = signal(&s, OFFER_OFF, NOW + 20_000, Some(NOW));
    let mut big = BoostsPaidArgs::from_body(&delivery_body(1, u128::MAX)).unwrap();
    big.totals.input = u64::MAX;
    big.totals.cached = u64::MAX;
    big.totals.output = u64::MAX;
    big.totals.commission = u128::MAX;
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        big.totals.epoch = u32::MAX;
    }
    // The feature report must carry actual native chain-time bounds. Keep
    // all maximum event numeric fields, except the impossible service epoch.
    let (s, a3) = ok(
        &s,
        at(wallet(), method::BOOSTS_PAID, big.to_body(), 10, RICH),
    );
    let paid = a3
        .event_intents
        .iter()
        .find(|e| e.event_name == event::PAID)
        .unwrap();
    assert_eq!(
        paid.fields_binary,
        common::event_fields(&[
            ("amount", EventValue::U128(u128::MAX)),
            ("cached", EventValue::U64(u64::MAX)),
            ("commission", EventValue::U128(u128::MAX)),
            (
                "free_shell",
                EventValue::U128(
                    RICH - tee_market_api::ROOT_GET_TAP_ROUTE
                        - ROOT_FEE
                        - tee_market_api::root_claim_funding(1, 1)
                )
            ),
            ("input", EventValue::U64(u64::MAX)),
            ("mining_epoch", EventValue::U64(big.totals.epoch.into())),
            ("model_hash", EventValue::Data(big.model_hash.to_vec())),
            ("output", EventValue::U64(u64::MAX)),
            ("paid_n", EventValue::U64(big.totals.paid_n.into())),
            ("refused_n", EventValue::U64(big.totals.refused_n.into())),
            ("stream", EventValue::Address(avm(big.stream))),
        ])
    );
    let (s, a4) = get_reward(&s, 2_000);
    let (s, a5) = ok(&s, reply(0, 1, u128::MAX));
    let (_, a6) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 2_001, RICH),
    );
    let (_, a7) = ok(
        &s,
        at(wallet(), method::BOOSTS_PAID, delivery_body(1, 1), 3_000, 0),
    );
    let created = deploy_by(Caller::Internal(avm(wallet())));
    for out in [&created, &a1, &a2, &a3, &a4, &a5, &a6, &a7] {
        for e in &out.event_intents {
            let f: Vec<_> = testing::fields(e).into_iter().map(|(n, _)| n).collect();
            let mut sorted = f.clone();
            sorted.sort();
            assert_eq!(f, sorted, "{}", e.event_name);
            assert!(testing::event_size(e) <= 500, "{}", e.event_name);
        }
    }
    assert!(names(&a3).contains(&event::PAID));
    assert!(names(&a7).contains(&event::DROPPED));
}

#[test]
fn steady_deliveries_hold_at_most_three_portions() {
    // One delivery per 300 s mining epoch, 900 blocks apart: a portion lives
    // in its own epoch and the next, so the Boosts holds at most three, and
    // the wallet's rent counts only those epochs (review 23.11).
    let mut s = installed(0, 0);
    let mut max = 0;
    for i in 0..288u32 {
        let (next, _) = deliver(&s, 1, 5, 5 + 900 * i);
        s = next;
        max = max.max(state(&s).portions());
    }
    assert_eq!(max, 3);
}

fn buy_call(levels: u8, time: u32, seq: u32) -> Call {
    buy_at(0, levels, time, seq)
}

fn buy_at(expected_level: u8, levels: u8, time: u32, seq: u32) -> Call {
    buy_generation(0, expected_level, levels, time, seq)
}

fn buy_generation(
    expected_generation: u32,
    expected_level: u8,
    levels: u8,
    time: u32,
    seq: u32,
) -> Call {
    let mut c = at(
        wallet(),
        method::BOOSTS_BUY,
        tee_market_api::BoostsBuyArgs {
            wallet_key: KEY,
            levels,
            expected_level,
            expected_generation,
        }
        .to_body(),
        seq,
        RICH,
    );
    c.time = time;
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_ATTACHMENT)];
    c
}

fn purchase(s: &[u8], levels: u8, time: u32, seq: u32) -> (Vec<u8>, MessageOutput) {
    let st = state(s);
    let mut current = s.to_vec();
    if st.offers > 0 && st.deals == 0 && u64::from(time) > st.credited_through.max(u64::from(NOW)) {
        let counts = from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(
                st.offers,
                st.deals,
                st.credited_through.max(u64::from(NOW)),
                u64::from(time),
            ),
            time,
        );
        // A later ordinary renewal cannot execute in a block before the
        // retained state. The old fixture's default block1 was immaterial
        // to the legacy time-only route; supply its actual current epoch.
        #[cfg(feature = "provider-eligibility-prototype")]
        let counts = Call {
            seq_no: u32::try_from(st.epoch_start.max(1)).unwrap(),
            ..counts
        };
        current = ok(s, counts).0;
    }
    ok(
        &current,
        buy_generation(
            state(&current).generation,
            state(&current).level,
            levels,
            time,
            seq,
        ),
    )
}

fn installed(level: u8, balance: u128) -> Vec<u8> {
    let mut s = state(&fresh());
    s.level = level;
    s.balance = balance;
    s.wallet_key = Some(KEY);
    s.root_level = Some(level);
    s.membership = Some(Membership {
        effective: Some(EffectiveLevel { epoch: 0, level }),
        ..Membership::default()
    });
    let mut raw = vec![ROLE_BOOSTS];
    s.encode(&mut raw);
    raw
}

#[test]
fn buy_requires_the_newest_valid_snapshot_from_each_exact_catalog_key() {
    let s = installed(72, 999_999);
    let c = buy_at(72, 1, NOW, 1);
    let class = series_class(4);
    let seed = initial_series(4).unwrap();
    let snapshot = pack_series(&seed).to_vec();
    let same_account = Address::new([2; 32], catalog().account_id());
    let same_dapp = Address::new(catalog().dapp_id(), [3; 32]);
    for read in [
        (catalog(), class, Vec::new()),
        (same_account, class, vec![(class, snapshot.clone())]),
        (same_dapp, class, vec![(class, snapshot.clone())]),
        (catalog(), class + 1, vec![(class, snapshot.clone())]),
        (catalog(), class, vec![(class + 1, snapshot.clone())]),
        (
            catalog(),
            class,
            vec![(class, snapshot.clone()), (class, vec![0; 239])],
        ),
    ] {
        let out = with_reads(&s, &c, &[read]);
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none());
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
    let out = testing::call::<Boosts>(&s, c.clone());
    assert_eq!(out.status_code, status::NOT_READY);

    let mut repriced = seed;
    repriced[0].0 = 17;
    let live = pack_series(&repriced).to_vec();
    let out = with_reads(
        &s,
        &c,
        &[(catalog(), class, vec![(class, snapshot), (class, live)])],
    );
    assert_eq!(out.status_code, 0);
    let bought = testing::state(&out);
    assert_eq!(
        (state(&bought).level, state(&bought).balance),
        (73, 999_982)
    );
    assert_eq!(state(&bought).purchases[0].price, 17);
    let original = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    repriced[0].0 = 27;
    for replay in [
        testing::call::<Boosts>(&bought, c.clone()),
        with_reads(
            &bought,
            &c,
            &[(
                catalog(),
                class,
                vec![(class, pack_series(&repriced).to_vec())],
            )],
        ),
    ] {
        assert_eq!(replay.status_code, 0);
        assert_eq!(testing::state(&replay), bought);
        assert!(replay.outbound_intents.is_empty());
        assert_eq!(replay.event_intents[0].event_name, event::PURCHASE_REPLAYED);
        assert_eq!(
            replay.event_intents[0].fields_binary,
            original.fields_binary
        );
    }
}

#[test]
fn a_cross_series_buy_uses_both_prices_and_refuses_a_probabilistic_part() {
    let c = buy_at(23, 2, NOW, 1);
    let s = installed(23, 100);
    let (a, b) = (series_class(1), series_class(2));
    let mut first = initial_series(1).unwrap();
    let mut second = initial_series(2).unwrap();
    first[23] = (5, CHANCE_ONE, 0);
    second[0] = (9, 900, 0);
    let read =
        |class, terms: &Series| (catalog(), class, vec![(class, pack_series(terms).to_vec())]);
    for reads in [
        vec![read(a, &first)],
        vec![read(a, &first), read(b, &second)],
    ] {
        let out = with_reads(&s, &c, &reads);
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none());
    }
    second[0].1 = CHANCE_ONE;
    let out = with_reads(&s, &c, &[read(a, &first), read(b, &second)]);
    assert_eq!(out.status_code, 0);
    let bought = state(&testing::state(&out));
    assert_eq!((bought.level, bought.balance), (25, 86));
}

#[test]
fn an_appended_series_does_not_extend_the_purchase_limit() {
    let s = installed(96, 7);
    let c = buy_at(96, 1, NOW, 1);
    let class = series_class(5);
    let series = [(7, CHANCE_ONE, 0); SERIES_LEVELS as usize];
    let out = with_reads(
        &s,
        &c,
        &[(
            catalog(),
            class,
            vec![(class, pack_series(&series).to_vec())],
        )],
    );
    assert_eq!(out.status_code, status::MALFORMED);
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty());
}

#[test]
fn series_iv_purchases_are_sequential_and_preserve_global_populations_once() {
    let mut s = installed(72, PRICES[72..].iter().sum());
    let mut root_state = fresh_root();
    root_state.levels[72] = 1;
    let mut first_result = None;
    for before in 72..96 {
        let old_balance = state(&s).balance;
        let request = buy_at(before, 1, NOW, 1);
        let (next, out) = ok(&s, request);
        s = next;
        assert_eq!(state(&s).level, before + 1);
        assert_eq!(state(&s).balance, old_balance - PRICES[usize::from(before)]);
        let transitions = sent(&out, method::ROOT_LEVEL_TRANSITION);
        assert_eq!(transitions.len(), 1);
        let x = transitions[0];
        let root_out = testing::call_with_callback_request::<mining_root::MiningRoot>(
            &root_state.to_bytes(),
            paying(
                Call::new(
                    x.destination,
                    Caller::Internal(avm(me())),
                    x.method_id,
                    x.body.clone(),
                    NOW,
                ),
                &x.extra,
            ),
            method::ROOT_LEVEL_TRANSITION,
        );
        assert_eq!(root_out.status_code, 0);
        root_state = mining_root::State::from_bytes(&testing::state(&root_out)).unwrap();
        assert_eq!(root_state.levels.iter().sum::<i64>(), 1);
        for (level, count) in root_state.levels.iter().enumerate() {
            assert_eq!(*count, i64::from(level == usize::from(before + 1)));
        }
        let original = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::LEVEL)
            .unwrap();
        let (same, repeat) = ok(&s, buy_at(before, 1, NOW + 1, 1));
        assert_eq!(same, s);
        assert!(repeat.outbound_intents.is_empty());
        assert_eq!(repeat.event_intents.len(), 1);
        assert_eq!(repeat.event_intents[0].event_name, event::PURCHASE_REPLAYED);
        assert_eq!(
            repeat.event_intents[0].fields_binary,
            original.fields_binary
        );
        assert!(testing::event_size(&repeat.event_intents[0]) <= 500);
        if before == 72 {
            first_result = Some(original.fields_binary.clone());
        }
    }
    assert_eq!((state(&s).level, state(&s).balance), (96, 0));
    assert_eq!(state(&s).purchases.len(), 24);
    // A delayed duplicate of the first purchase still returns its own original
    // balance/result after all later parts have been bought.
    let (same, repeat) = ok(&s, buy_at(72, 1, NOW + 10, 1));
    assert_eq!(same, s);
    assert!(repeat.outbound_intents.is_empty());
    assert_eq!(repeat.event_intents.len(), 1);
    assert_eq!(repeat.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    assert_eq!(repeat.event_intents[0].fields_binary, first_result.unwrap());
    assert_eq!(refused(&s, buy_at(96, 1, NOW, 1)), status::MALFORMED);
}

#[test]
fn series_iv_refuses_skips_and_insufficient_balance_without_a_deduction() {
    let s = installed(72, PRICES[72] - 1);
    assert_eq!(refused(&s, buy_at(72, 1, NOW, 1)), status::NOT_COVERED);
    assert_eq!(state(&s).level, 72);
    assert_eq!(state(&s).balance, PRICES[72] - 1);
    let s = installed(72, u128::MAX);
    assert_eq!(refused(&s, buy_at(72, 2, NOW, 1)), status::MALFORMED);
    assert_eq!(refused(&s, buy_at(73, 1, NOW, 1)), status::MALFORMED);
    assert_eq!(
        refused(&installed(71, u128::MAX), buy_at(71, 2, NOW, 1)),
        status::MALFORMED
    );
    let (_, out) = purchase(&installed(72, PRICES[72]), 1, NOW, 1);
    let level = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(testing::field(level, "level_after"), Some(73));
    assert_eq!(testing::field(level, "balance"), Some(0));
}

#[test]
fn the_last_series_iii_level_can_be_bought_exactly() {
    let s = installed(71, PRICES[71]);
    assert_eq!(refused(&s, buy_at(71, 2, NOW, 1)), status::MALFORMED);
    let (bought, _) = ok(&s, buy_at(71, 1, NOW, 1));
    let after = state(&bought);
    assert_eq!((after.level, after.balance), (72, 0));
}

#[test]
fn a_funded_purchase_replays_after_spending_the_entire_boosts_balance() {
    let s = installed(72, PRICES[72]);
    let (bought, first) = purchase(&s, 1, NOW, 1);
    assert_eq!(state(&bought).balance, 0);
    let (unchanged, repeat) = ok(&bought, buy_at(72, 1, NOW + 1, 2));
    assert_eq!(unchanged, bought);
    assert!(repeat.outbound_intents.is_empty());
    assert_eq!(repeat.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    let original = first
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(
        repeat.event_intents[0].fields_binary,
        original.fields_binary
    );
}

#[test]
fn catalog_state_preserves_levels_balances_and_work() {
    let mut original = state(&installed(72, 123_456));
    original.taps = vec![Work {
        level: 71,
        amount: 12,
        provider: PROVIDER,
    }];
    original.old_taps = vec![Work {
        level: 70,
        amount: 34,
        provider: PROVIDER,
    }];
    let bytes = original.to_bytes();
    let decoded = BoostsState::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.to_bytes(), bytes);
    assert!(decoded.purchases.is_empty());
    // Pre-catalog state belongs to a separately deployed immutable contract.
    let old = &bytes[..bytes.len() - 69];
    assert!(BoostsState::from_bytes(old).is_err());
    let mut old_with_receipt_count = old.to_vec();
    old_with_receipt_count.push(0);
    assert!(BoostsState::from_bytes(&old_with_receipt_count).is_err());
}

#[test]
fn all_series_iv_purchase_receipts_fit_the_wallets_rent_budget() {
    let mut s = state(&installed(96, 0));
    let empty_len = s.to_bytes().len();
    s.purchases = (72..96)
        .map(|before| PurchaseReceipt {
            before,
            root_sent: true,
            balance: 0,
            price: PRICES[usize::from(before)] as u64,
        })
        .collect();
    let raw = s.to_bytes();
    let receipt_bytes = 24 * tee_market_api::BOOSTS_RECEIPT_BYTES as usize;
    assert_eq!(raw.len() - empty_len, receipt_bytes);
    assert_eq!(BoostsState::from_bytes(&raw).unwrap(), s);
    assert_eq!(BoostsState::from_bytes(&raw).unwrap().to_bytes(), raw);
    s.generation = u32::MAX;
    let raw = s.to_bytes();
    assert_eq!(raw.len() - empty_len, receipt_bytes);
    assert_eq!(BoostsState::from_bytes(&raw).unwrap(), s);
}

#[test]
fn withdrawal_starts_a_new_installation_path_with_buyable_series_iv() {
    let s = installed(72, 2 * PRICES[72] + 14_410_000);
    let old_request = buy_generation(0, 72, 1, NOW, 1);
    let (s, _) = ok(&s, old_request);
    assert_eq!(state(&s).purchases.len(), 1);
    let (s, _) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, RICH),
    );
    assert_eq!(state(&s).level, 0);
    assert_eq!(state(&s).generation, 1);
    assert!(state(&s).purchases.is_empty());
    // A generation remains stored even when there are no receipts.
    assert_eq!(BoostsState::from_bytes(&s[1..]).unwrap().to_bytes(), s[1..]);
    let (s, _) = purchase(&s, 72, NOW, 1);
    assert_eq!(state(&s).level, 72);
    assert_eq!(
        refused(&s, buy_generation(0, 72, 1, NOW, 1)),
        status::MALFORMED
    );
    let (s, out) = purchase(&s, 1, NOW, 1);
    assert_eq!((state(&s).level, state(&s).balance), (73, 0));
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    // Validate the generation before looking up an otherwise matching receipt.
    assert_eq!(
        refused(&s, buy_generation(0, 72, 1, NOW, 1)),
        status::MALFORMED
    );
    let (same, replay) = ok(&s, buy_generation(1, 72, 1, NOW + 1, 1));
    assert_eq!(same, s);
    assert!(replay.outbound_intents.is_empty());
    let original = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(replay.event_intents.len(), 1);
    assert_eq!(replay.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    assert_eq!(
        replay.event_intents[0].fields_binary,
        original.fields_binary
    );
}

#[test]
fn generation_overflow_refuses_withdrawal_without_any_effect() {
    let mut original = state(&installed(73, 123));
    original.generation = u32::MAX;
    original.locked = 456;
    original.purchases.push(PurchaseReceipt {
        before: 72,
        root_sent: true,
        balance: 123,
        price: 42,
    });
    let mut s = vec![ROLE_BOOSTS];
    original.encode(&mut s);
    assert_eq!(
        refused(
            &s,
            at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, RICH)
        ),
        status::FULL
    );
    assert_eq!(state(&s), original);
}

#[test]
fn generation_suffix_roundtrips_and_refuses_partial_counters() {
    let original = state(&installed(72, 123));
    let base = original.to_bytes();
    assert_eq!(BoostsState::from_bytes(&base).unwrap().generation, 0);
    let mut generated = original.clone();
    generated.generation = 1;
    let bytes = generated.to_bytes();
    let generation_start = base.iter().zip(&bytes).position(|(a, b)| a != b).unwrap();
    assert_eq!(&bytes[..generation_start], &base[..generation_start]);
    assert_eq!(
        &bytes[generation_start..generation_start + 5],
        &[1, 0, 0, 0, 0]
    );
    assert_eq!(BoostsState::from_bytes(&bytes).unwrap(), generated);
    for count_bytes in 0..5 {
        assert!(BoostsState::from_bytes(&bytes[..generation_start + count_bytes]).is_err());
    }
    for count_bytes in 1..8 {
        assert!(BoostsState::from_bytes(&bytes[..generation_start + 5 + count_bytes]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(BoostsState::from_bytes(&trailing).is_err());
}

#[test]
fn purchase_is_atomic_and_requires_attached_shell_even_on_a_rich_account() {
    let (s, _) = signal(&installed(0, 0), OFFER_ON, NOW, None);
    let time = NOW + 3000;
    assert_eq!(refused(&s, buy_call(1, time, 1)), status::NOT_COVERED);
    let (s, _) = signal(&s, OFFER_OFF, time, Some(NOW));
    for amount in [
        0,
        BOOSTS_ROUTE - 1,
        tee_market_api::BOOSTS_BUY_ATTACHMENT - 1,
    ] {
        let mut c = buy_call(2, time, 1);
        c.value = vec![(SHELL_CURRENCY_ID, amount)];
        assert_eq!(refused(&s, c), status::NOT_COVERED);
    }
    assert_eq!(refused(&s, buy_call(3, time, 1)), status::NOT_COVERED);
    for n in [0, MAX_LEVEL + 1, u8::MAX] {
        assert_eq!(refused(&s, buy_call(n, time, 1)), status::MALFORMED);
    }
    let mut stranger = buy_call(1, time, 1);
    stranger.from = Caller::Internal(avm(a(9)));
    assert_eq!(refused(&s, stranger), status::UNAUTHORIZED);
    let (s, out) = purchase(&s, 2, time, 1);
    assert_eq!(
        (state(&s).level, state(&s).balance, state(&s).deals),
        (2, 500, 0)
    );
    assert_eq!(state(&s).wallet_key, Some(KEY));
    assert_eq!(state(&s).root_level, Some(2));
    let o = sent(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(o.len(), 1);
    assert_eq!(
        o[0].fuel_fee_shells + common::DELIVERY_FEE,
        tee_market_api::ROOT_LEVEL_TRANSITION_ROUTE
    );
    let x = EpochLevelUpdate::from_body(&o[0].body).unwrap().0;
    assert_eq!((x.join, x.old_level, x.new_level), (false, 0, 2));
    for e in &out.event_intents {
        assert!(testing::event_size(e) <= 500);
    }
}

#[test]
fn an_unfunded_withdrawal_refuses_without_reset_or_deferred_transition() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = purchase(&s, 2, NOW + 3000, 1);
    assert_eq!(
        refused(&s, at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, 0)),
        status::NOT_COVERED
    );
    assert_eq!((state(&s).level, state(&s).root_level), (2, Some(2)));
    let (s, out) = ok(
        &s,
        at(
            wallet(),
            method::BOOSTS_WITHDRAW,
            Vec::new(),
            1,
            MEMBERSHIP_ROUTE,
        ),
    );
    let x = EpochLevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body)
        .unwrap()
        .0;
    assert_eq!((x.join, x.old_level, x.new_level), (false, 2, 0));
    let (_, out) = get_reward(&s, 1);
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
}

#[test]
fn purchase_uses_existing_work_funding_for_finished_epoch_rewards() {
    let (s, _) = signal(&installed(0, 0), OFFER_ON, NOW, None);
    let (s, _) = deliver(&s, 1, 6, 1100);
    let counts = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, u64::from(NOW), u64::from(NOW + 3000)),
        NOW + 3000,
    );
    #[cfg(feature = "provider-eligibility-prototype")]
    let counts = Call {
        seq_no: 1100,
        ..counts
    };
    let (s, _) = ok(&s, counts);
    let c = buy_call(1, NOW + 3000, 3000);
    let (s, out) = ok(&s, c);
    assert_eq!(requests(&out).len(), 1);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert_eq!(state(&s).portions(), 0);
    assert!(!names(&out).contains(&event::DROPPED));
}

#[test]
fn wallet_to_boosts_to_root_counts_a_buyer_without_any_deal_and_changes_b() {
    use tee_market_api::{Amount, SendArgs};
    let f = owner_wallet_fixture(&shared(), &KEY, false, NOW);
    let mut w = f.state.clone();
    let r = fresh_root().to_bytes();
    let init = f.child_init();
    let join = sent(&init, method::ROOT_INITIAL_JOIN)[0];
    let (mut r, accepted) = root_receive_effect_from(&r, join, 0, f.boosts);
    assert_eq!(accepted.status_code, 0);
    let response = sent(&accepted, method::BOOSTS_INITIAL_JOINED)[0];
    let pending = testing::state(&init);
    let confirmed = call(
        &pending,
        f.credit_call(at(
            root(),
            response.method_id,
            response.body.clone(),
            1,
            RICH,
        )),
    );
    let s = testing::applied(&pending, &confirmed);
    let (s, offer) = ok(
        &s,
        f.credit_call(from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, NOW.into(), NOW.into()),
            NOW,
        )),
    );
    assert!(sent(&offer, method::ROOT_LEVEL_TRANSITION).is_empty());
    let mut s = ok(
        &s,
        f.credit_call(from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, NOW.into(), u64::from(NOW + 3000)),
            NOW + 3000,
        )),
    )
    .0;
    let before_b = mining_root::coefficients(&[0; tee_market_api::MAMABOARD_LEVELS]);
    for (nonce, levels, expected) in [(1, 1, 1), (2, 1, 2)] {
        let send = SendArgs {
            to: f.boosts,
            method: method::BOOSTS_BUY,
            value: vec![Amount {
                currency_id: SHELL_CURRENCY_ID,
                amount: tee_market_api::BOOSTS_BUY_ATTACHMENT,
            }],
            fuel: 0,
            body: tee_market_api::BoostsBuyArgs {
                wallet_key: [0xff; 32],
                levels,
                expected_level: state(&s).level,
                expected_generation: state(&s).generation,
            }
            .to_body(),
        };
        let mut c = Call::new(
            avm(f.wallet),
            Caller::External(f.signer),
            method::WALLET_SEND,
            send.to_body(),
            NOW + 3000,
        );
        c.nonce = u64::from(c.time) * 1000 + nonce;
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let out = testing::call::<wallet::Wallet>(&w, c);
        assert_eq!(out.status_code, 0);
        w = testing::state(&out);
        let buy = sent(&out, method::BOOSTS_BUY)[0];
        assert_eq!(buy.fuel_fee_shells, MINING_FUEL);
        assert_eq!(
            tee_market_api::BoostsBuyArgs::from_body(&buy.body)
                .unwrap()
                .wallet_key,
            f.id
        );
        let mut c = f.credit_call(from(
            wallet(),
            method::BOOSTS_BUY,
            buy.body.clone(),
            NOW + 3000,
        ));
        c.value = buy
            .extra
            .iter()
            .map(|a| (a.currency_id, a.amount))
            .collect();
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let (next, out) = ok(&s, c);
        s = next;
        assert_eq!(state(&s).level, expected);
        assert_eq!(state(&s).deals, 0);
        assert_eq!(state(&s).portions(), 0);
        let x = sent(&out, method::ROOT_LEVEL_TRANSITION)[0];
        let out = testing::call_with_callback_request::<mining_root::MiningRoot>(
            &r,
            paying(
                Call::new(
                    x.destination,
                    Caller::Internal(avm(f.boosts)),
                    x.method_id,
                    x.body.clone(),
                    NOW + 3000,
                ),
                &x.extra,
            ),
            method::ROOT_LEVEL_TRANSITION,
        );
        assert_eq!(out.status_code, 0);
        r = testing::state(&out);
        let root = mining_root::State::from_bytes(&r).unwrap();
        assert_eq!(root.levels.iter().sum::<i64>(), 1);
        assert_eq!(root.levels[usize::from(expected)], 1);
        assert_ne!(mining_root::coefficients(&root.levels), before_b);
        let changes: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == tee_market_api::event::ROOT_COUNTS)
            .collect();
        assert_eq!(changes.len(), 2);
        for e in changes {
            let level = testing::field(e, "level").unwrap() as usize;
            assert_eq!(testing::field(e, "count"), Some(root.levels[level] as u128));
            assert_eq!(testing::field(e, "negative"), Some(0));
            assert!(testing::event_size(e) <= 500);
        }
    }
}

#[test]
fn a_refused_withdrawal_preserves_the_next_purchases_original_level() {
    let (s, _) = signal(&installed(0, 0), OFFER_ON, NOW, None);
    let (s, _) = purchase(&s, 2, NOW + 5000, 1);
    assert_eq!(
        refused(&s, at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, 0)),
        status::NOT_COVERED
    );
    let (_, out) = purchase(&s, 1, NOW + 20_000, 1);
    let m = sent(&out, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(m.len(), 1);
    let x = EpochLevelUpdate::from_body(&m[0].body).unwrap().0;
    assert_eq!((x.join, x.old_level, x.new_level), (false, 2, 3));
}

#[test]
fn a_purchase_uses_prepaid_funding_for_both_real_finished_epoch_requests() {
    let (s, _) = signal(&installed(0, 0), OFFER_ON, NOW, None);
    let (s, _) = deliver(&s, 1, 6, 1100);
    let (s, _) = deliver(&s, 1, 7, 2100);
    let (_, out) = purchase(&s, 1, NOW + 3000, 4000);
    assert_eq!(requests(&out).len(), 2);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert!(!names(&out).contains(&event::DROPPED));
    let shell_debit: u128 = out
        .outbound_intents
        .iter()
        .map(|o| {
            o.fuel_fee_shells
                + common::DELIVERY_FEE
                + o.extra
                    .iter()
                    .filter(|a| a.currency_id == SHELL_CURRENCY_ID)
                    .map(|a| a.amount)
                    .sum::<u128>()
        })
        .sum();
    // Work delivery prepaid the real reward requests; the purchase adds
    // only its own level transition funding.
    assert_eq!(
        shell_debit,
        tee_market_api::ROOT_LEVEL_TRANSITION_ROUTE
            + ROOT_FEE
            + 2 * (tee_market_api::root_claim_fuel(1, 1)
                + tee_market_api::DELIVERY_FEE
                + tee_market_api::ROOT_CREDIT_REPLY_FUNDING)
    );
}

#[test]
fn sales_and_no_sales_owner_claims_receive_a_forwarded_mint() {
    for sales in [true, false] {
        let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
        let (s, _) = purchase(&s, 2, NOW + 3000, 10);
        let mut root_state = fresh_root();
        // Another account's level count must survive this account's claims.
        root_state.reward.reward_adjustment = 1_000_000;
        root_state.reward.calc_reward_num = 1;
        root_state.levels[2] = 1;
        root_state.levels[5] = 3;
        let levels = root_state.levels;
        let mut r = root_state.to_bytes();
        let (s, delivered) = deliver(&s, 1, 70, 1100);
        let delivered_state = state(&s);
        assert_eq!(
            (
                delivered_state.level,
                delivered_state.root_level,
                delivered_state.locked
            ),
            (2, Some(2), 0)
        );
        let tap = sent(&delivered, method::ROOT_GET_TAP)[0];
        let input = TapInput::from_body(&tap.body).unwrap();
        assert_eq!((input.epoch, input.level, input.amount), (1000, 2, 70));
        let mut c = Call::new(
            tap.destination,
            Caller::Internal(avm(me())),
            tap.method_id,
            tap.body.clone(),
            NOW + 3000,
        );
        c.seq_no = 1100;
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        let c = paying(c, &tap.extra);
        let tapped = testing::call::<mining_root::MiningRoot>(&r, c);
        assert_eq!(tapped.status_code, 0);
        r = testing::state(&tapped);
        // Exactly one epoch later is deliberately too early (Miner.getReward).
        let (s, early) = get_reward(&s, 2000);
        assert!(requests(&early).is_empty());
        let early_state = state(&s);
        assert_eq!(
            (
                early_state.level,
                early_state.root_level,
                early_state.locked
            ),
            (2, Some(2), 0)
        );
        let (s, claimed) = if sales {
            deliver(&s, 2, 30, 3000)
        } else {
            get_reward(&s, 3000)
        };
        assert_eq!(
            sent(&claimed, method::ROOT_GET_TAP).len(),
            usize::from(sales)
        );
        let claimed_state = state(&s);
        assert_eq!(
            (
                claimed_state.level,
                claimed_state.root_level,
                claimed_state.locked
            ),
            (2, Some(2), 0)
        );
        if sales {
            let tap = sent(&claimed, method::ROOT_GET_TAP)[0];
            assert_eq!(TapInput::from_body(&tap.body).unwrap().level, 2);
        }
        let req = requests(&claimed);
        assert_eq!(req.len(), 1);
        assert_eq!(
            (
                req[0].epoch,
                req[0].portions[0].level,
                req[0].portions[0].amount
            ),
            (1000, 2, 70)
        );
        let claim = sent(&claimed, method::ROOT_TAP_REWARD)[0];
        let mut c = Call::new(
            claim.destination,
            Caller::Internal(avm(me())),
            claim.method_id,
            claim.body.clone(),
            NOW + 3000,
        );
        c.seq_no = 3000;
        c.value = claim
            .extra
            .iter()
            .map(|v| (v.currency_id, v.amount))
            .collect();
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        // The root is the system minter: the claim mints and forwards at once.
        let raw = testing::raw_input(&r, &c);
        let (rewarded, mints) =
            <mining_root::MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
                avm_contract_sdk::decode_message_input(&raw).unwrap(),
            );
        assert_eq!(rewarded.status_code, 0);
        assert_eq!(
            mining_root::State::from_bytes(&testing::state(&rewarded))
                .unwrap()
                .levels,
            levels
        );
        let amount = 1_000_000 * tee_market_api::MINING_DUR_TAP;
        assert_eq!(
            mints,
            [CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount,
            }]
        );
        assert_eq!(rewarded.outbound_intents.len(), 1);
        let payout = &rewarded.outbound_intents[0];
        assert_eq!(payout.destination, avm(me()));
        assert_eq!(payout.method_id, method::BOOSTS_NACKL);
        assert_eq!(payout.fuel_fee_shells, tee_market_api::BOOSTS_NACKL_FUEL);
        assert_eq!(payout.extra, mints);
        assert_eq!(
            NacklReply::from_body(&payout.body).unwrap(),
            NacklReply {
                epoch: 0,
                portions: 0,
            }
        );
        let before = state(&s);
        let mut c = at(root(), payout.method_id, payout.body.clone(), 3000, RICH);
        c.value = payout
            .extra
            .iter()
            .map(|v| (v.currency_id, v.amount))
            .collect();
        let (s, credited) = ok(&s, c);
        assert!(names(&credited).contains(&event::NACKL));
        let after = state(&s);
        assert_eq!(
            (after.locked, after.level, after.balance, after.accrued),
            (
                before.locked + amount,
                before.level,
                before.balance,
                before.accrued
            )
        );
        for out in [&delivered, &early, &claimed, &rewarded, &credited] {
            assert!(sent(out, method::RECEIVE).is_empty());
            assert!(sent(out, method::BOOSTS_WITHDRAW).is_empty());
            assert!(sent(out, method::ROOT_LEVEL_TRANSITION).is_empty());
            assert!(!names(out).contains(&event::WITHDRAWN));
        }
        let (_, duplicate) = get_reward(&s, 3001);
        assert!(requests(&duplicate).is_empty());
    }
}

#[test]
fn only_explicit_owner_withdrawal_resets_level_and_preserves_other_boosts_state() {
    let mut initial = state(&installed(2, 0));
    initial.locked = 900;
    initial.accrued = 123;
    initial.balance = 10_456;
    initial.offers = 2;
    initial.deals = 1;
    initial.since = u64::from(NOW);
    initial.epoch_start = 1000;
    initial.taps.push(Work {
        level: 2,
        amount: 7,
        provider: PROVIDER,
    });
    let mut s = vec![ROLE_BOOSTS];
    initial.encode(&mut s);
    for who in [root(), a(9), k1::wallet(&shared(), &[8; 32])] {
        assert_eq!(
            refused(&s, at(who, method::BOOSTS_WITHDRAW, Vec::new(), 1100, RICH)),
            status::UNAUTHORIZED
        );
    }
    for c in [
        at(wallet(), method::BOOSTS_COUNTS, counts(2, 1), 1100, RICH),
        at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 1100, RICH),
        at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(2, 9),
            1100,
            RICH,
        ),
        at(
            root(),
            method::BOOSTS_NACKL,
            NacklReply {
                epoch: 0,
                portions: 0,
            }
            .to_body(),
            1100,
            RICH,
        ),
        at(
            wallet(),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            1100,
            RICH,
        ),
    ] {
        let (next, out) = ok(&s, c);
        assert_eq!((state(&next).level, state(&next).locked), (2, 900));
        assert!(sent(&out, method::RECEIVE).is_empty());
        assert!(!names(&out).contains(&event::WITHDRAWN));
    }
    let (bought, out) = purchase(&s, 1, NOW, 1100);
    assert_eq!((state(&bought).level, state(&bought).locked), (3, 900));
    assert!(sent(&out, method::RECEIVE).is_empty());
    assert!(!names(&out).contains(&event::WITHDRAWN));
    let (next, out) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1100, RICH),
    );
    let mut expected = initial;
    expected.level = 0;
    expected.root_level = Some(0);
    expected
        .membership
        .get_or_insert_with(Membership::default)
        .confirm(EffectiveLevel {
            epoch: 2000,
            level: 0,
        });
    expected.locked = 0;
    expected.generation += 1;
    expected.failure = None;
    expected.purchases.clear();
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        method::ROOT_LEVEL_TRANSITION
    );
    assert_eq!(state(&next), expected);
    let returned = sent(&out, method::RECEIVE);
    assert_eq!(returned.len(), 1);
    assert_eq!(returned[0].destination, avm(wallet()));
    assert_eq!(
        returned[0]
            .extra
            .iter()
            .find(|v| v.currency_id == NACKL_CURRENCY_ID)
            .unwrap()
            .amount,
        900
    );
    let transition =
        EpochLevelUpdate::from_body(&sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body)
            .unwrap()
            .0;
    assert_eq!(
        (transition.join, transition.old_level, transition.new_level),
        (false, 2, 0)
    );
    let mut root_state = fresh_root();
    root_state.epoch_start = 1000;
    // Two other accounts share our level and another three use level five.
    root_state.total_locked = transition.unlocked;
    root_state.levels[2] = 3;
    root_state.levels[5] = 3;
    let root_out = testing::call_with_callback_request::<mining_root::MiningRoot>(
        &root_state.to_bytes(),
        paying(
            Call::new(
                avm(root()),
                Caller::Internal(avm(me())),
                method::ROOT_LEVEL_TRANSITION,
                EpochLevelUpdate(transition).to_body(),
                NOW,
            ),
            &common::shell(ROOT_FEE),
        ),
        method::ROOT_LEVEL_TRANSITION,
    );
    assert_eq!(root_out.status_code, 0);
    root_state.levels[2] -= 1;
    root_state.levels[0] += 1;
    assert_eq!(
        mining_root::State::from_bytes(&testing::state(&root_out))
            .unwrap()
            .levels,
        root_state.levels
    );
}

#[test]
fn withdrawal_updates_root_for_a_recognized_amount_or_an_unreported_reset() {
    let mut before = state(&fresh());
    before.wallet_key = Some(KEY);
    for (locked, root_level, expected) in [
        (0, Some(0), false),
        (0, Some(2), true),
        (900, Some(0), true),
    ] {
        before.locked = locked;
        before.level = root_level.unwrap_or(0);
        before.root_level = root_level;
        before.membership = Some(Membership {
            effective: root_level.map(|level| EffectiveLevel { epoch: 0, level }),
            ..Membership::default()
        });
        let mut raw = vec![ROLE_BOOSTS];
        before.encode(&mut raw);
        let (raw, output) = ok(
            &raw,
            at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1100, RICH),
        );
        let moved = sent(&output, method::ROOT_LEVEL_TRANSITION);
        assert_eq!(moved.len(), usize::from(expected));
        if let Some(message) = moved.first() {
            assert_eq!(message.destination, avm(root()));
            let update = EpochLevelUpdate::from_body(&message.body).unwrap().0;
            assert_eq!(
                (update.unlocked, update.imported, update.new_level),
                (locked, 0, 0)
            );
            assert_eq!(
                (update.join, update.old_level),
                (root_level.is_none(), root_level.unwrap_or(0))
            );
        }
        assert_eq!(
            sent(&output, method::RECEIVE).len(),
            usize::from(locked != 0)
        );
        assert_eq!((state(&raw).locked, state(&raw).root_level), (0, Some(0)));
    }
}

#[test]
fn every_owner_action_checks_the_complete_wallet_address_before_decoding() {
    let s = fresh();
    let w = wallet();
    let impostors = [
        Caller::Internal(avm(Address::new([0xee; 32], w.account_id()))),
        Caller::Internal(avm(k1::wallet(&shared(), &[8; 32]))),
        Caller::Internal(avm(Address::new(w.dapp_id(), [0xee; 32]))),
        Caller::External(KEY),
    ];
    for method in [
        method::BOOSTS_COUNTS,
        method::BOOSTS_BUY,
        method::BOOSTS_PAID,
        method::BOOSTS_GET_REWARD,
        method::BOOSTS_WITHDRAW,
        0xa9ba7810cd1adb45,
        0xc0717a12019c834d,
    ] {
        for who in impostors {
            let c = Call::new(avm(me()), who, method, common::abi_bytes(&[]), NOW);
            assert_eq!(refused(&s, c), status::UNAUTHORIZED, "method {method}");
        }
    }
    let r = root();
    for who in [
        Caller::External(KEY),
        Caller::Internal(avm(Address::new([0xee; 32], r.account_id()))),
        Caller::Internal(avm(Address::new(r.dapp_id(), [0xee; 32]))),
    ] {
        let c = Call::new(
            avm(me()),
            who,
            method::BOOSTS_NACKL,
            common::abi_bytes(&[]),
            NOW,
        );
        assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    }
}

#[test]
fn nackl_locked_maximum_accepts_zero_but_refuses_overflow_atomically() {
    let (s, _) = ok(&fresh(), reply(0, 1, u128::MAX));
    assert_eq!(state(&s).locked, u128::MAX);
    let (same, out) = ok(&s, reply(u64::MAX, u16::MAX, 0));
    assert_eq!(state(&same).locked, u128::MAX);
    assert_eq!(testing::field(&out.event_intents[0], "amount"), Some(0));
    assert_eq!(refused(&s, reply(0, 1, 1)), status::MALFORMED);
    assert_eq!(state(&s).locked, u128::MAX);
}

#[test]
fn boosted_owner_purchase_refuses_a_changed_wallet_key() {
    let mut initial = state(&fresh());
    initial.wallet_key = Some(KEY);
    initial.balance = u128::MAX;
    let mut s = vec![ROLE_BOOSTS];
    initial.encode(&mut s);
    let mut c = buy_call(1, NOW, 1);
    c.body = tee_market_api::BoostsBuyArgs {
        wallet_key: [8; 32],
        levels: 1,
        expected_level: 0,
        expected_generation: 0,
    }
    .to_body();
    assert_eq!(refused(&s, c), status::UNAUTHORIZED);
}

#[test]
fn accrual_and_credit_saturate_without_wrapping_at_u128_maximum() {
    let mut initial = state(&fresh());
    initial.offers = 1;
    initial.since = u64::from(NOW) + 100;
    initial.accrued = u128::MAX;
    initial.balance = u128::MAX;
    let mut s = vec![ROLE_BOOSTS];
    initial.encode(&mut s);
    let (s, _) = ok(&s, from(wallet(), method::BOOSTS_COUNTS, counts(1, 0), NOW));
    assert_eq!(state(&s).accrued, u128::MAX);
    assert_eq!(state(&s).balance, u128::MAX);
    let (s, _) = purchase(&s, 1, NOW + 200, 1);
    assert_eq!(state(&s).balance, u128::MAX - PRICES[0]);
    assert_eq!(state(&s).accrued, u128::MAX);
}

#[test]
fn obsolete_commit_reveal_methods_are_not_exposed() {
    let state = fresh();
    for (method, body) in [
        (0xa9ba7810cd1adb45, ([1u8; 32], 1u8).to_body()),
        (0xc0717a12019c834d, [1u8; 32].to_body()),
    ] {
        assert_eq!(
            refused(&state, from(wallet(), method, body, NOW)),
            status::MALFORMED
        );
    }
}

fn attempt_rand(c: &Call, generation: u32, before: u8, chance: u32, wins: bool) -> [u8; 32] {
    (0u32..)
        .map(|i| {
            let mut rand = [0; 32];
            rand[..4].copy_from_slice(&i.to_le_bytes());
            rand
        })
        .find(|rand| attempt_succeeds(rand, &addr(c.to), generation, before, chance) == wins)
        .unwrap()
}

#[test]
fn attempts_follow_their_chance_and_certain_levels_never_draw() {
    let me = Address([5; 64]);
    assert!(attempt_succeeds(&[0; 32], &me, 0, 10, CHANCE_ONE));
    assert!(!(0u8..=255).any(|i| attempt_succeeds(&[i; 32], &me, 0, 80, 0)));
    let chance = CHANCES_PPB[72];
    let draws = 20_000u32;
    let wins = (0..draws)
        .filter(|i| {
            let mut rand = [0; 32];
            rand[..4].copy_from_slice(&i.to_le_bytes());
            attempt_succeeds(&rand, &me, 0, 72, chance)
        })
        .count();
    let expected = f64::from(chance) / f64::from(CHANCE_ONE) * f64::from(draws);
    assert!((wins as f64 - expected).abs() < 0.01 * f64::from(draws));
}

#[test]
fn a_failed_attempt_burns_its_price_resets_to_72_and_replays_its_result() {
    let s = installed(73, 1_000_000);
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[1] = (72_000, 500_000_000, 72);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    let mut c = buy_at(73, 1, NOW, 1);

    c.rand = attempt_rand(&c, 0, 73, 500_000_000, true);
    let won = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(won.status_code, 0);
    let after = state(&testing::state(&won));
    assert_eq!(
        (after.level, after.balance, after.generation),
        (74, 928_000, 0)
    );
    assert!(won
        .event_intents
        .iter()
        .any(|e| e.event_name == event::LEVEL));

    c.rand = attempt_rand(&c, 0, 73, 500_000_000, false);
    let lost = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(lost.status_code, 0);
    let failed = testing::state(&lost);
    let after = state(&failed);
    assert_eq!(
        (after.level, after.balance, after.generation),
        (72, 928_000, 1)
    );
    assert!(after.purchases.is_empty());
    assert_eq!(after.root_level, Some(73));
    assert_eq!(after.membership.unwrap().pending.unwrap().level, 72);
    assert!(!lost.outbound_intents.is_empty());
    let original = lost
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ATTEMPT_FAILED)
        .unwrap();

    let replay = with_reads(&failed, &c, std::slice::from_ref(&read));
    assert_eq!(replay.status_code, 0);
    assert_eq!(testing::state(&replay), failed);
    assert!(replay.outbound_intents.is_empty());
    assert_eq!(replay.event_intents[0].event_name, event::PURCHASE_REPLAYED);
    assert_eq!(
        replay.event_intents[0].fields_binary,
        original.fields_binary
    );

    let stale = buy_at(72, 1, NOW, 2);
    assert_eq!(refused(&failed, stale), status::MALFORMED);
    let next = buy_generation(1, 72, 1, NOW, 2);
    let confirmed = confirm_level(&failed, 1000, 72, 1, 0);
    let (again, _) = ok(&testing::applied(&failed, &confirmed), next);
    assert_eq!(state(&again).level, 73);
}

#[test]
fn v18_failures_charge_each_new_attempt_and_preserve_replay() {
    use tee_market_api::mamaboard::initial_reset;

    let terms: Series = core::array::from_fn(|i| {
        (
            PRICES[72 + i] as u64,
            CHANCES_PPB[72 + i],
            initial_reset(73 + i as u8),
        )
    });
    let class = series_class(4);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    for before in [72u8, 73, 74, 94, 95] {
        let price = PRICES[usize::from(before)];
        let reset = initial_reset(before + 1);
        let next_price = PRICES[usize::from(reset)];
        let balance = price + 2 * next_price;
        let original = installed(before, balance);
        let mut request = buy_generation(0, before, 1, NOW, 1);
        request.rand = attempt_rand(&request, 0, before, CHANCES_PPB[usize::from(before)], false);
        let lost = with_reads(&original, &request, std::slice::from_ref(&read));
        assert_eq!(lost.status_code, 0);
        let failed = testing::state(&lost);
        let after = state(&failed);
        assert_eq!((after.level, after.root_level), (reset, Some(before)));
        assert_eq!(
            after.membership.as_ref().unwrap().pending.map(|p| p.level),
            (before != reset).then_some(reset)
        );
        assert_eq!((after.balance, after.generation), (balance - price, 1));
        assert_eq!(after.failure.unwrap().receipt.price, price as u64);

        let replay = with_reads(&failed, &request, std::slice::from_ref(&read));
        assert_eq!(replay.status_code, 0);
        assert_eq!(testing::state(&replay), failed);
        assert!(replay.outbound_intents.is_empty());

        let mut next = buy_generation(1, reset, 1, NOW, 2);
        next.rand = attempt_rand(&next, 1, reset, CHANCES_PPB[usize::from(reset)], false);
        let confirmed = if before != reset {
            testing::applied(&failed, &confirm_level(&failed, 1000, reset, 1, 0))
        } else {
            failed.clone()
        };
        let retry = with_reads(&confirmed, &next, std::slice::from_ref(&read));
        assert_eq!(retry.status_code, 0);
        let after_retry = state(&testing::state(&retry));
        assert_eq!(after_retry.balance, balance - price - next_price);
        assert_eq!(after_retry.generation, 2);
        assert_eq!(after_retry.level, initial_reset(reset + 1));

        request.rand = attempt_rand(&request, 0, before, CHANCES_PPB[usize::from(before)], true);
        let won = with_reads(&original, &request, std::slice::from_ref(&read));
        assert_eq!(won.status_code, 0);
        let after_win = state(&testing::state(&won));
        assert_eq!(
            (after_win.level, after_win.balance),
            (before + 1, balance - price)
        );
    }
}

#[test]
fn a_closed_level_refuses_the_attempt() {
    let s = installed(72, 1_000_000);
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[0].1 = 0;
    let out = with_reads(
        &s,
        &buy_at(72, 1, NOW, 1),
        &[(
            catalog(),
            class,
            vec![(class, pack_series(&terms).to_vec())],
        )],
    );
    assert_eq!(out.status_code, status::CLOSED);
    assert!(out.state_update.is_none());
}

#[test]
fn a_failed_attempt_returns_to_the_reset_level_of_its_catalog_entry() {
    let s = installed(90, 10_000_000);
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[18] = (4_320_000, 500_000_000, 84);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    let mut c = buy_at(90, 1, NOW, 1);
    c.rand = attempt_rand(&c, 0, 90, 500_000_000, false);
    let lost = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(lost.status_code, 0);
    let after = state(&testing::state(&lost));
    assert_eq!((after.level, after.root_level), (84, Some(90)));
    assert_eq!(after.membership.unwrap().pending.unwrap().level, 84);
    let failed = lost
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ATTEMPT_FAILED)
        .unwrap();
    let fields = decode_event_fields(&failed.fields_binary).unwrap();
    assert!(fields
        .iter()
        .any(|f| f.name == "level_after" && f.value == EventValue::U64(84)));
}

#[test]
fn a_buy_without_a_valid_catalog_snapshot_never_takes_a_free_price() {
    let s = installed(72, 1_000_000);
    let class = series_class(4);
    let mut zero = initial_series(4).unwrap();
    zero[0].0 = 0;
    let truncated = pack_series(&initial_series(4).unwrap())[..SERIES_BYTES - 1].to_vec();
    for snapshots in [
        Vec::new(),
        vec![(class, pack_series(&zero).to_vec())],
        vec![(class, truncated)],
    ] {
        let out = with_reads(&s, &buy_at(72, 1, NOW, 1), &[(catalog(), class, snapshots)]);
        assert_eq!(out.status_code, status::NOT_READY);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
}

#[test]
fn withdrawal_has_no_receipt_gate_and_does_not_repeat_the_nackl_transfer() {
    let mut st = state(&fresh());
    st.locked = 900;
    st.failure = Some(FailedAttempt {
        generation: 0,
        receipt: PurchaseReceipt {
            before: 72,
            root_sent: true,
            balance: 123,
            price: 42,
        },
        reset: 72,
    });
    st.generation = 1;
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let (done, out) = ok(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, RICH),
    );
    let after = state(&done);
    assert_eq!((after.locked, after.level), (0, 0));
    assert!(after.failure.is_none() && after.purchases.is_empty());
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        method::ROOT_LEVEL_TRANSITION
    );
    let payment = sent(&out, method::RECEIVE)[0];
    assert_eq!(
        payment
            .extra
            .iter()
            .find(|c| c.currency_id == NACKL_CURRENCY_ID)
            .unwrap()
            .amount,
        900
    );
    let (_, second) = ok(
        &done,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 12, 0),
    );
    assert!(sent(&second, method::RECEIVE).is_empty());
}

#[test]
fn purchase_replay_needs_no_new_transition_funding() {
    let s = installed(72, PRICES[72]);
    let (done, _) = ok(&s, buy_generation(0, 72, 1, NOW, 1));
    let mut replay = buy_generation(0, 72, 1, NOW, 1);
    replay.value.clear();
    replay.balance = vec![(SHELL_CURRENCY_ID, 0)];
    let (same, out) = ok(&done, replay);
    assert_eq!(same, done);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::PURCHASE_REPLAYED]);
}

pub(super) fn acug(target: u8, hash: u8) -> Vec<u8> {
    [b"ACUG".as_slice(), &[target; 32], &[hash; 32], &[0; 4]].concat()
}

#[test]
fn k4_boosts_upgrades_only_from_its_own_wallet() {
    let s = fresh();
    let (after, out) = ok(&s, from(wallet(), method::CODE_UPGRADE, acug(9, 7), 1_000));
    assert_eq!(after, s);
    assert_eq!(
        out.code_upgrade_intent,
        Some(CodeUpgradeIntent {
            target_selected_code_id: [9; 32],
            expected_code_hash: [7; 32],
        })
    );
    for who in [
        root(),
        catalog(),
        a(9),
        k1::wallet(&shared(), &[0x33; 32]),
        Address::new([0x99; 32], wallet().account_id()),
        Address::new(wallet().dapp_id(), [0x99; 32]),
    ] {
        assert_eq!(
            refused(&s, from(who, method::CODE_UPGRADE, acug(9, 7), 1_000)),
            status::UNAUTHORIZED
        );
    }
    let external = Call::new(
        avm(me()),
        Caller::External(KEY),
        method::CODE_UPGRADE,
        acug(9, 7),
        1_000,
    );
    assert_eq!(refused(&s, external), status::UNAUTHORIZED);
    for body in [
        acug(8, 7),
        acug(9, 0),
        acug(0, 7),
        acug(9, 7)[..71].to_vec(),
    ] {
        assert_eq!(
            refused(&s, from(wallet(), method::CODE_UPGRADE, body, 1_000)),
            status::MALFORMED
        );
    }
}

#[test]
fn idle_seconds_are_credited_only_as_the_root_clips_them() {
    let s = fresh();
    let mut c = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    c.value = if cfg!(feature = "provider-eligibility-prototype") {
        Vec::new()
    } else {
        vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)]
    };
    c.balance = c.value.clone();
    let out = call(&s, c);
    let raw = testing::state(&out);
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        assert_eq!(state(&raw).balance, 0);
        assert!(!names(&out).contains(&event::CREDITED));
        let request = sent(&out, method::ROOT_IDLE);
        assert_eq!(request.len(), 1);
        assert_eq!(request[0].destination, avm(root()));
        assert_eq!(
            tee_market_api::Idle::from_body(&request[0].body).unwrap(),
            tee_market_api::Idle {
                wallet_key: KEY,
                endpoint: PROVIDER,
                earned_from: 100,
                earned_to: 160,
                code: [8; 32],
            }
        );
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        assert_eq!(
            (state(&raw).balance, state(&raw).credited_through),
            (60, 160)
        );
        assert!(names(&out).contains(&event::CREDITED));
        assert!(sent(&out, method::ROOT_IDLE).is_empty());
    }

    let mut poor = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    poor.value = vec![(SHELL_CURRENCY_ID, BOOSTS_ROUTE)];
    poor.balance = poor.value.clone();
    let poor = call(&s, poor);
    assert!(sent(&poor, method::ROOT_IDLE).is_empty());
    assert_eq!(
        state(&testing::applied(&s, &poor)).balance,
        if cfg!(feature = "provider-eligibility-prototype") {
            60
        } else {
            0
        }
    );
    // Recorded work keeps its actual reward-request funding.
    let mut reserved = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        reserved.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
    }
    let mut held = state(&s);
    held.taps.push(Work {
        level: 0,
        amount: 1,
        provider: PROVIDER,
    });
    let mut held_state = vec![ROLE_BOOSTS];
    held.encode(&mut held_state);
    reserved.balance = vec![(
        SHELL_CURRENCY_ID,
        (if cfg!(feature = "provider-eligibility-prototype") {
            0
        } else {
            tee_market_api::BOOSTS_IDLE_FUNDING
        }) + tee_market_api::root_claim_funding(1, 1)
            - 1,
    )];
    let reserved = call(&held_state, reserved);
    assert!(sent(&reserved, method::ROOT_IDLE).is_empty());
    assert_eq!(state(&testing::applied(&held_state, &reserved)).balance, 0);

    // Existing legacy Root reply authorization remains separate from the
    // feature's already-credited native range.
    #[cfg(feature = "provider-eligibility-prototype")]
    let raw = fresh();
    let credit = |who: Address, from_s: u64, to_s: u64| {
        from(
            who,
            method::BOOSTS_IDLE_CREDIT,
            tee_market_api::IdleCredit {
                earned_from: from_s,
                earned_to: to_s,
            }
            .to_body(),
            200,
        )
    };
    assert_eq!(
        refused(&raw, credit(wallet(), 120, 150)),
        status::UNAUTHORIZED
    );
    let (raw, out) = ok(&raw, credit(root(), 120, 150));
    assert_eq!(
        (state(&raw).balance, state(&raw).credited_through),
        (30, 150)
    );
    assert!(names(&out).contains(&event::CREDITED));
    let (raw, _) = ok(&raw, credit(root(), 100, 150));
    assert_eq!(state(&raw).balance, 30);
}

#[test]
fn an_epoch_recorded_by_two_codes_is_claimed_as_mixed() {
    let (s, _) = deliver(&installed(0, 0), 1, 1, 10);
    assert_eq!(state(&s).taps_code, [8; 32]);
    let mut st = state(&s);
    st.taps_code = [7; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let (s, _) = deliver(&raw, 1, 1, 20);
    assert_eq!(state(&s).taps_code, tee_market_api::MIXED_BOOSTS_CODE);
    // A mixed-code epoch stays mixed when another code supplies new work.
    let mut st = state(&s);
    st.taps_code = [0; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(state(&raw).taps_code, [0; 32]);
    let (s, _) = deliver(&raw, 1, 1, 30);
    assert_eq!(state(&s).taps_code, tee_market_api::MIXED_BOOSTS_CODE);
}

#[test]
fn both_epoch_codes_round_trip() {
    let (s, _) = deliver(&installed(0, 0), 1, 1, 10);
    let mut st = state(&s);
    st.old_taps = st.taps.clone();
    st.old_taps_code = [9; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    assert_eq!(state(&raw), st);
}

/// K4: an upgrade from its own wallet keeps the Boosts obligations: the level, the boosts
/// balance, the held portion and the locked NACKL keep their exact state bytes.
#[test]
fn k4_a_boosts_upgrade_keeps_balances_and_locked_nackl() {
    let s = fresh();
    let (s, _) = signal(&s, OFFER_ON, NOW, None);
    let (s, _) = signal(&s, OFFER_OFF, NOW + 3_000, Some(NOW));
    let (s, _) = purchase(&s, 2, NOW + 3_000, 10);
    let (s, _) = deliver(&s, 1, 1, 10);
    let (s, _) = ok(&s, reply(0, 1, 900));
    let before = state(&s);
    assert_eq!((before.level, before.balance, before.locked), (2, 500, 900));
    let (after, out) = ok(
        &s,
        from(wallet(), method::CODE_UPGRADE, acug(9, 7), NOW + 3_000),
    );
    assert!(out.code_upgrade_intent.is_some());
    assert_eq!(after, s);
}

/// A Boosts message delivered to the root with the SHELL it attached.
fn paying(mut c: Call, extra: &[CurrencyAmount]) -> Call {
    c.value = extra.iter().map(|v| (v.currency_id, v.amount)).collect();
    c
}

#[test]
fn a_retired_withdrawal_suffix_is_refused() {
    let original = state(&fresh());
    let mut bytes = original.to_bytes();
    original.generation.encode(&mut bytes);
    900u128.encode(&mut bytes);
    0u128.encode(&mut bytes);
    assert!(BoostsState::from_bytes(&bytes).is_err());
}

#[test]
fn withdrawal_keeps_one_real_claim_per_nonempty_epoch_without_storage_advance() {
    let mut st = state(&fresh());
    st.wallet_key = Some(KEY);
    st.epoch_start = 1000;
    st.epoch_start_old = 0;
    st.taps = vec![
        Work {
            level: 0,
            amount: 1,
            provider: PROVIDER
        };
        2
    ];
    st.old_taps = vec![Work {
        level: 0,
        amount: 2,
        provider: PROVIDER,
    }];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let claim_funding = tee_market_api::root_claim_funding(1, 1);
    let balance = 2 * claim_funding + BOOSTS_ROUTE + ROOT_FEE + 123;
    let (after, out) = ok(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1100, balance),
    );
    assert!(sent(&out, method::RECEIVE).is_empty());
    // No NACKL is locked: even the123 surplus SHELL stays after the reset.
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    assert!(out.callback_intents.is_empty());
    assert_eq!(balance, 2 * claim_funding + BOOSTS_ROUTE + ROOT_FEE + 123);
    let mut c = at(
        wallet(),
        method::BOOSTS_GET_REWARD,
        Vec::new(),
        3000,
        2 * claim_funding,
    );
    c.value.clear();
    let (after, claims) = ok(&after, c);
    assert_eq!(requests(&claims).len(), 2);
    assert_eq!(state(&after).portions(), 0);
    assert!(!names(&claims).contains(&event::DROPPED));
}

#[test]
fn withdrawal_cannot_spend_the_only_funding_of_one_recorded_claim() {
    let mut st = state(&installed(1, 123));
    st.locked = 900;
    st.taps = vec![Work {
        level: 1,
        amount: 7,
        provider: PROVIDER,
    }];
    st.taps_code = [8; 32];
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let claim_funding = tee_market_api::root_claim_funding(1, 1);
    assert_eq!(
        claim_funding,
        tee_market_api::root_claim_fuel(1, 1)
            + tee_market_api::DELIVERY_FEE
            + CALLBACK_FEE
            + tee_market_api::ROOT_CREDIT_REPLY_FUNDING
    );
    assert_eq!(
        refused(
            &raw,
            at(
                wallet(),
                method::BOOSTS_WITHDRAW,
                Vec::new(),
                11,
                claim_funding
            )
        ),
        status::NOT_COVERED
    );
    assert_eq!(state(&raw), st);
    let required = claim_funding + MEMBERSHIP_ROUTE + BOOSTS_ROUTE;
    assert_eq!(
        refused(
            &raw,
            at(
                wallet(),
                method::BOOSTS_WITHDRAW,
                Vec::new(),
                11,
                required - 1
            )
        ),
        status::NOT_COVERED
    );
    assert_eq!(state(&raw), st);
    let (after, out) = ok(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, required),
    );
    assert_eq!(state(&after).root_level, Some(0));
    assert_eq!(state(&after).taps, st.taps);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert_eq!(
        sent(&out, method::RECEIVE)[0].extra,
        vec![CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount: 900
        }]
    );
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(
        out.callback_intents[0].handler_method_id,
        method::ROOT_LEVEL_TRANSITION
    );
    let (_, claimed) = ok(
        &after,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            2000,
            claim_funding,
        ),
    );
    assert_eq!(requests(&claimed).len(), 1);
    assert!(!names(&claimed).contains(&event::DROPPED));
}

#[test]
fn sync_preserves_claims_and_paid_work_uses_constructor_membership() {
    let claim_funding = tee_market_api::root_claim_funding(1, 1);
    let transition = BOOSTS_ROUTE + ROOT_FEE;
    {
        let mut st = state(&fresh());
        st.wallet_key = Some(KEY);
        st.root_level = Some(0);
        st.level = 1;
        st.taps = vec![Work {
            level: 0,
            amount: 7,
            provider: PROVIDER,
        }];
        let mut raw = vec![ROLE_BOOSTS];
        st.encode(&mut raw);
        let (after, out) = ok(
            &raw,
            at(
                wallet(),
                method::BOOSTS_GET_REWARD,
                Vec::new(),
                11,
                claim_funding,
            ),
        );
        assert_eq!(state(&after).root_level, st.root_level);
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
        let mut buy = buy_generation(0, 1, 1, NOW, 11);
        buy.balance = vec![(SHELL_CURRENCY_ID, transition)];
        assert_eq!(refused(&raw, buy), status::NOT_COVERED);
    }
    // Physical working balance, not a second per-report Wallet attachment.
    let immediate = tee_market_api::ROOT_GET_TAP_ROUTE + ROOT_FEE;
    for balance in [
        immediate + claim_funding,
        immediate + claim_funding + 300_004,
    ] {
        let c = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 7),
            11,
            balance,
        );
        let (after, out) = ok(&fresh(), c);
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
        assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
        assert_eq!(state(&after).root_level, Some(0));
        assert_eq!(state(&after).taps.len(), 1);
        let next = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(2, 9),
            1012,
            immediate + 2 * claim_funding,
        );
        let (next_state, next) = ok(&after, next);
        assert_eq!(sent(&next, method::ROOT_GET_TAP).len(), 1);
        assert!(sent(&next, method::ROOT_LEVEL_TRANSITION).is_empty());
        let (_, claimed) = get_reward(&next_state, 3000);
        assert_eq!(requests(&claimed).len(), 2);
    }
}

#[test]
fn ordinary_paid_reports_increase_only_the_actual_dynamic_claim_hold() {
    let mut raw = installed(1, 123);
    let immediate = tee_market_api::ROOT_GET_TAP_ROUTE + ROOT_FEE;
    // Successive ordinary same-level deliveries use the exact available
    // working balance and remain one independent row and Root tap each.
    let mut last = 0;
    for n in 1..=24usize {
        let hold = tee_market_api::root_claim_funding(n, 1);
        assert!(hold >= last);
        let (after, out) = ok(
            &raw,
            at(
                wallet(),
                method::BOOSTS_PAID,
                delivery_body(n as u64, n as u128),
                1100,
                hold + immediate,
            ),
        );
        assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
        assert_eq!(state(&after).taps.len(), n);
        assert_eq!(claim_keep(&state(&after)), hold);
        assert_eq!(testing::field(&out.event_intents[0], "free_shell"), Some(0));
        // The current tenth-SHELL rounding holds the same 3.4 SHELL
        // receiver quote for 1 through 23 same-level portions.
        if n == 20 || n == 23 {
            assert_eq!(hold, tee_market_api::root_claim_funding(1, 1));
        }
        // At 24, 3.3 + .0024*24 + .043 = 3.4006, so one actual
        // additional tenth is protected, not one charge per report.
        if n == 24 {
            assert_eq!(hold, last + tee_market_api::FEE_UNIT / 10);
            assert_eq!(
                hold,
                tee_market_api::root_claim_funding(1, 1) + tee_market_api::FEE_UNIT / 10
            );
        }
        last = hold;
        raw = after;
    }
    let (_, claimed) = ok(
        &raw,
        at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 3000, last),
    );
    let requests = requests(&claimed);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].portions.len(), 24);
    assert_eq!(
        requests[0]
            .portions
            .iter()
            .map(|p| p.amount)
            .collect::<Vec<_>>(),
        (1..=24).collect::<Vec<_>>()
    );
}

#[test]
fn paid_admission_preserves_held_claims_and_funds_only_a_new_nonempty_epoch() {
    let claim_funding = tee_market_api::root_claim_funding(1, 1);
    let tap_funding = tee_market_api::ROOT_GET_TAP_ROUTE + ROOT_FEE;
    for current_empty in [false, true] {
        let mut st = state(&installed(1, 123));
        st.epoch_start = 1000;
        st.epoch_start_old = 0;
        let held = vec![Work {
            level: 1,
            amount: 7,
            provider: PROVIDER,
        }];
        if current_empty {
            st.old_taps = held;
            st.old_taps_code = [8; 32];
        } else {
            st.taps = held;
            st.taps_code = [8; 32];
        }
        let mut raw = vec![ROLE_BOOSTS];
        st.encode(&mut raw);
        let new_claim = if current_empty { claim_funding } else { 0 };
        let required = claim_funding + tap_funding + new_claim;
        for available in [claim_funding, required - 1] {
            let (after, out) = ok(
                &raw,
                at(
                    wallet(),
                    method::BOOSTS_PAID,
                    delivery_body(1, 9),
                    1100,
                    available,
                ),
            );
            assert_eq!(state(&after), st);
            assert!(out.outbound_intents.is_empty());
            assert_eq!(names(&out), [event::DROPPED]);
            assert_eq!(
                testing::field(&out.event_intents[0], "reason"),
                Some(dropped::NO_ROUTE.into())
            );
            let (_, claim) = ok(
                &after,
                at(
                    wallet(),
                    method::BOOSTS_GET_REWARD,
                    Vec::new(),
                    3000,
                    claim_funding,
                ),
            );
            assert_eq!(requests(&claim).len(), 1);
            assert!(!names(&claim).contains(&event::DROPPED));
        }
        let mut funded = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 9),
            1100,
            required,
        );
        funded.value = vec![(SHELL_CURRENCY_ID, tap_funding + new_claim)];
        let (after, out) = ok(&raw, funded);
        assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
        assert_eq!(state(&after).portions(), 2);
        assert!(!names(&out).contains(&event::DROPPED));
        let claims = 1 + usize::from(current_empty);
        let (_, claimed) = ok(
            &after,
            at(
                wallet(),
                method::BOOSTS_GET_REWARD,
                Vec::new(),
                3000,
                claim_funding * claims as u128,
            ),
        );
        assert_eq!(requests(&claimed).len(), claims);
        assert!(!names(&claimed).contains(&event::DROPPED));
    }
}

#[test]
fn a_fresh_purchase_requires_exactly_the_fixed_three_hundredths_funding() {
    assert_eq!(tee_market_api::BOOSTS_BUY_FUNDING, 30_000_000);
    let initial = installed(0, PRICES[0]);
    let mut c = buy_generation(0, 0, 1, NOW, 11);
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_ATTACHMENT - 1)];
    assert_eq!(refused(&initial, c.clone()), status::NOT_COVERED);
    c.value[0].1 = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    c.balance = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_ATTACHMENT - 1)];
    assert_eq!(refused(&initial, c.clone()), status::NOT_COVERED);
    c.balance[0].1 = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    let (after, out) = ok(&initial, c);
    assert_eq!(state(&after).level, 1);
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    assert_eq!(out.outbound_intents[0].extra, common::shell(ROOT_FEE));
}

#[test]
fn first_paid_work_uses_the_confirmed_constructor_membership() {
    let (raw, output) = deliver(&fresh(), 1, 1000, 11);
    assert!(sent(&output, method::ROOT_LEVEL_TRANSITION).is_empty());
    let taps = sent(&output, method::ROOT_GET_TAP);
    assert_eq!(taps.len(), 1);
    let tap = TapInput::from_body(&taps[0].body).unwrap();
    assert_eq!((tap.level, tap.epoch, tap.amount), (0, 0, 1000));
    assert_eq!(state(&raw).taps.len(), 1);
    let (_, output) = get_reward(&raw, 2001);
    assert_eq!(requests(&output).len(), 1);
}

#[test]
fn paid_without_authenticated_reward_readiness_never_retains_work() {
    let s = installed(0, 0);
    let c = at(wallet(), method::BOOSTS_PAID, delivery_body(1, 1), 10, RICH);
    for reads in [
        Vec::new(),
        vec![(
            wallet(),
            tee_market_api::ROOT_REWARD_READY_CLASS,
            vec![(tee_market_api::ROOT_REWARD_READY_CLASS, Vec::new())],
        )],
        vec![(root(), tee_market_api::ROOT_REWARD_READY_CLASS, Vec::new())],
    ] {
        let output = with_reads(&s, &c, &reads);
        assert_eq!(output.status_code, 0);
        assert_eq!(testing::applied(&s, &output), s);
        assert!(output.outbound_intents.is_empty());
        assert_eq!(names(&output), [event::DROPPED]);
        assert_eq!(
            testing::field(&output.event_intents[0], "reason"),
            Some(dropped::REWARD_NOT_READY.into())
        );
        assert_eq!(
            testing::field(&output.event_intents[0], "free_shell"),
            Some(RICH)
        );
    }
    let (active, output) = ok(&s, c);
    assert_eq!(output.status_code, 0);
    assert_eq!(state(&active).taps.len(), 1);
}

// Build the actual SDK read frame with independently supplied event metadata.
fn paid_with_readiness_metadata(
    state: &[u8],
    c: &Call,
    name: &str,
    topics: &[Address],
    fields: &[EventField],
) -> MessageOutput {
    #[cfg(feature = "provider-eligibility-prototype")]
    if name == tee_market_api::event::ROOT_REWARD_READY
        && topics == [root()]
        && matches!(fields, [EventField {name,value:EventValue::U64(1)}] if name=="configured")
        && c.from == Caller::Internal(avm(wallet()))
    {
        if let Some((c, provider)) = minute_paid_fixture(c) {
            let (authority, proof) = complete_time_fixture(&c, provider);
            let raw = raw_with_time_proof(state, &c, authority, &[proof], true, None);
            return Boosts::process_message(decode_message_input(&raw).unwrap());
        }
    }
    let mut raw = testing::raw_input(state, c);
    let mut requests = vec![1, 0, 0, 0];
    root().encode(&mut requests);
    tee_market_api::ROOT_REWARD_READY_CLASS.encode(&mut requests);
    let mut replies = vec![1, 0, 0, 0, 0, 0, 1, 0];
    replies.extend_from_slice(&[0; 48]);
    tee_market_api::ROOT_REWARD_READY_CLASS.encode(&mut replies);
    (name.len() as u16).encode(&mut replies);
    (topics.len() as u16).encode(&mut replies);
    let encoded = encode_event_fields(fields).unwrap();
    (encoded.len() as u32).encode(&mut replies);
    replies.extend_from_slice(name.as_bytes());
    for topic in topics {
        64u16.encode(&mut replies);
        topic.encode(&mut replies);
    }
    replies.extend_from_slice(&encoded);
    let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
    let message_at = length_at + 4;
    let msg_len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
    raw[length_at..message_at].copy_from_slice(&(msg_len + requests.len() as u32).to_le_bytes());
    raw[message_at + 1] |= 8;
    let section_at = message_at + 176;
    raw.splice(section_at..section_at, requests);
    raw.truncate(raw.len() - 4);
    (replies.len() as u32).encode(&mut raw);
    raw.extend_from_slice(&replies);
    Boosts::process_message(decode_message_input(&raw).unwrap())
}

mod idle_accrual;
mod purchase_events;
mod purchase_matching;
mod reward_requests;
mod unused_copy;

#[test]
fn paid_authenticates_the_readiness_topic_name_and_exact_configured_field() {
    let (held, _) = ok(
        &installed(0, 0),
        at(wallet(), method::BOOSTS_PAID, delivery_body(1, 1), 10, RICH),
    );
    let before = state(&held);
    assert_eq!(before.taps.len(), 1);
    // A valid request would roll to a new epoch and retain a new portion.
    let c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(2, 1),
        1010,
        RICH,
    );
    let good = EventField {
        name: "configured".into(),
        value: EventValue::U64(1),
    };
    let valid_name = tee_market_api::event::ROOT_REWARD_READY;
    let cases = [
        (valid_name, vec![], vec![good.clone()]),
        (valid_name, vec![wallet()], vec![good.clone()]),
        (valid_name, vec![root(), root()], vec![good.clone()]),
        ("tee.mining_root.reward", vec![root()], vec![good.clone()]),
        (valid_name, vec![root()], vec![]),
        (
            valid_name,
            vec![root()],
            vec![EventField {
                name: "other".into(),
                value: EventValue::U64(1),
            }],
        ),
        (
            valid_name,
            vec![root()],
            vec![EventField {
                name: "configured".into(),
                value: EventValue::U64(0),
            }],
        ),
        (
            valid_name,
            vec![root()],
            vec![EventField {
                name: "configured".into(),
                value: EventValue::Data(vec![1]),
            }],
        ),
        (
            valid_name,
            vec![root()],
            vec![
                good.clone(),
                EventField {
                    name: "extra".into(),
                    value: EventValue::U64(1),
                },
            ],
        ),
    ];
    for (name, topics, fields) in cases {
        let output = paid_with_readiness_metadata(&held, &c, name, &topics, &fields);
        assert_eq!(output.status_code, 0, "{name} {topics:?} {fields:?}");
        assert_eq!(testing::applied(&held, &output), held);
        assert!(output.outbound_intents.is_empty());
        assert_eq!(names(&output), [event::DROPPED]);
        assert_eq!(
            testing::field(&output.event_intents[0], "reason"),
            Some(dropped::REWARD_NOT_READY.into())
        );
    }
    let output = paid_with_readiness_metadata(&held, &c, valid_name, &[root()], &[good]);
    assert_eq!(output.status_code, 0, "{output:?}");
    let after = state(&testing::applied(&held, &output));
    assert_eq!(after.epoch_start, 1000);
    assert_eq!(after.taps.len(), 1);
}

mod event_records;
mod idle_replies;

#[test]
fn a_purchase_keeps_paid_work_at_the_epochs_original_level() {
    fn root_effects(raw: &mut Vec<u8>, output: &MessageOutput, seq: u32) {
        for effect in &output.outbound_intents {
            if effect.destination != avm(root()) {
                continue;
            }
            let mut c = paying(
                Call::new(
                    effect.destination,
                    Caller::Internal(avm(me())),
                    effect.method_id,
                    effect.body.clone(),
                    NOW,
                ),
                &effect.extra,
            );
            c.seq_no = seq;
            c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
            let result = if effect.method_id == method::ROOT_LEVEL_TRANSITION {
                testing::call_with_callback_request::<mining_root::MiningRoot>(
                    raw,
                    c,
                    method::ROOT_LEVEL_TRANSITION,
                )
            } else {
                testing::call::<mining_root::MiningRoot>(raw, c)
            };
            assert_eq!(result.status_code, 0);
            *raw = testing::state(&result);
        }
    }
    let mut root_state = fresh_root();
    root_state.levels[89] = 1;
    root_state.reward.reward_adjustment = 1_000;
    root_state.reward.calc_reward_num = 1;
    let mut root_raw = root_state.to_bytes();
    let (boosts, first) = deliver(&installed(89, u128::MAX / 2), 1, 1_000, 11);
    root_effects(&mut root_raw, &first, 11);
    let original = mining_root::State::from_bytes(&root_raw).unwrap().taps[0].clone();
    assert!(original.coefficients[89] > 0);
    assert_eq!(original.coefficients[90], 0);
    let (boosts, purchase) = purchase(&boosts, 1, NOW, 12);
    assert_eq!(state(&boosts).level, 90);
    root_effects(&mut root_raw, &purchase, 12);
    let (boosts, second) = deliver(&boosts, 2, 2_000, 13);
    assert!(state(&boosts).taps.iter().all(|work| work.level == 89));
    let paid = TapInput::from_body(&sent(&second, method::ROOT_GET_TAP)[0].body).unwrap();
    assert_eq!((paid.epoch, paid.level, paid.amount), (0, 89, 2_000));
    root_effects(&mut root_raw, &second, 13);
    let current = mining_root::State::from_bytes(&root_raw).unwrap();
    assert_eq!(current.taps[0].coefficients, original.coefficients);
    assert_eq!(current.taps[0].taps[89], 3_000);
    assert_eq!(current.taps[0].taps[90], 0);
    let (boosts, next) = deliver(&boosts, 3, 500, 1001);
    assert!(state(&boosts).taps.iter().all(|work| work.level == 90));
    let paid = TapInput::from_body(&sent(&next, method::ROOT_GET_TAP)[0].body).unwrap();
    assert_eq!((paid.epoch, paid.level, paid.amount), (1000, 90, 500));
    root_effects(&mut root_raw, &next, 1001);
    let (_, claimed) = get_reward(&boosts, 2001);
    let effect = sent(&claimed, method::ROOT_TAP_REWARD)[0];
    let mut c = paying(
        Call::new(
            effect.destination,
            Caller::Internal(avm(me())),
            effect.method_id,
            effect.body.clone(),
            NOW,
        ),
        &effect.extra,
    );
    c.seq_no = 2001;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    let input = testing::raw_input(&root_raw, &c);
    let (result, minted) =
        <mining_root::MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
            decode_message_input(&input).unwrap(),
        );
    assert_eq!(result.status_code, 0);
    assert_eq!(minted.len(), 1);
    assert!(minted[0].amount > 0);
    assert!(minted[0].amount <= original.basic_reward);
    // Two separately floored shares of one level lose at most one unit.
    assert!(original.basic_reward - minted[0].amount <= 1);
}

#[test]
fn a_purchase_before_first_epoch_work_keeps_effective_level_until_next_cut() {
    let (boosts, _) = deliver(&installed(89, u128::MAX / 2), 1, 1_000, 11);
    let (boosts, _) = purchase(&boosts, 1, NOW, 1001);
    assert_eq!(state(&boosts).level, 90);
    let (boosts, work) = deliver(&boosts, 2, 2_000, 1002);
    assert!(state(&boosts).taps.iter().all(|work| work.level == 89));
    let paid = TapInput::from_body(&sent(&work, method::ROOT_GET_TAP)[0].body).unwrap();
    assert_eq!((paid.epoch, paid.level), (1000, 89));
}

/// Process the actual Root output, not an assumed successful local sync.
fn root_receive_effect(raw: &[u8], effect: &OutboundIntent, seq: u32) -> (Vec<u8>, MessageOutput) {
    root_receive_effect_from(raw, effect, seq, me())
}
fn root_receive_effect_from(
    raw: &[u8],
    effect: &OutboundIntent,
    seq: u32,
    sender: Address,
) -> (Vec<u8>, MessageOutput) {
    let mut c = paying(
        Call::new(
            effect.destination,
            Caller::Internal(avm(sender)),
            effect.method_id,
            effect.body.clone(),
            NOW,
        ),
        &effect.extra,
    );
    c.seq_no = seq;
    if effect.method_id == method::ROOT_INITIAL_JOIN {
        c.balance = c.value.clone();
    }
    let out = if effect.method_id == method::ROOT_LEVEL_TRANSITION {
        testing::call_with_callback_request::<mining_root::MiningRoot>(
            raw,
            c,
            method::ROOT_LEVEL_TRANSITION,
        )
    } else {
        testing::call::<mining_root::MiningRoot>(raw, c)
    };
    (testing::applied(raw, &out), out)
}

#[test]
fn constructor_registers_before_the_first_eligible_sale_without_a_second_join() {
    let f = owner_wallet_fixture(&shared(), &KEY, false, NOW);
    let notice = tee_market_api::OfferNotice {
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: PROVIDER,
    };
    let mut c = Call::new(
        avm(f.wallet),
        Caller::Internal(avm(k1::book(&shared(), &notice.model_name, 0))),
        method::WALLET_OFFER_ON,
        notice.to_body(),
        NOW,
    );
    c.seq_no = 10;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    let offered = testing::call::<wallet::Wallet>(&f.state, c);
    assert_eq!(offered.status_code, 0);
    let notice = sent(&offered, method::BOOSTS_COUNTS)[0];
    let stamped = BoostsCounts::from_body(&notice.body).unwrap();
    assert_eq!(
        (stamped.offers, stamped.deals, stamped.wallet_key),
        (1, 0, f.id)
    );
    let mut c = f.credit_call(at(
        wallet(),
        notice.method_id,
        notice.body.clone(),
        11,
        RICH,
    ));
    c.value = notice
        .extra
        .iter()
        .map(|a| (a.currency_id, a.amount))
        .collect();
    let joined = f.child_init();
    assert_eq!(joined.status_code, 0);
    assert!(joined.callback_intents.is_empty());
    let pending = testing::state(&joined);
    assert_eq!(state(&pending).wallet_key, Some(f.id));
    assert!(
        state(&pending)
            .membership
            .as_ref()
            .unwrap()
            .pending
            .unwrap()
            .initial_join
    );
    let transition = sent(&joined, method::ROOT_INITIAL_JOIN)[0];
    assert_eq!(<[u8; 32]>::from_body(&transition.body).unwrap(), f.id);
    assert_eq!(
        transition.extra,
        common::shell(ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE)
    );
    assert_eq!(
        transition.fuel_fee_shells,
        tee_market_api::ROOT_INITIAL_JOIN_FUEL
    );
    // The real Book offer while waiting for the constructor's reply cannot join.
    let count = call(&pending, c);
    assert!(sent(&count, method::ROOT_INITIAL_JOIN).is_empty());
    assert!(sent(&count, method::ROOT_LEVEL_TRANSITION).is_empty());
    let pending = testing::applied(&pending, &count);
    let duplicate = call(
        &pending,
        f.credit_call(at(wallet(), method::BOOSTS_COUNTS, counts(2, 0), 12, RICH)),
    );
    assert!(sent(&duplicate, method::ROOT_LEVEL_TRANSITION).is_empty());
    let pending = testing::applied(&pending, &duplicate);
    let mut initial_root = fresh_root();
    initial_root.reward.reward_adjustment = 1000;
    initial_root.reward.calc_reward_num = 1;
    let (root_raw, accepted) =
        root_receive_effect_from(&initial_root.to_bytes(), transition, 1100, f.boosts);
    assert_eq!(accepted.status_code, 0);
    assert!(accepted.callback_result_body.is_empty());
    let response = sent(&accepted, method::BOOSTS_INITIAL_JOINED)[0];
    assert_eq!(response.fuel_fee_shells, tee_market_api::BOOSTS_INIT_FUEL);
    assert!(response.extra.is_empty());
    let (effective, level) = <(u64, u8)>::from_body(&response.body).unwrap();
    assert_eq!((effective, level), (2000, 0));
    let response_call = f.credit_call(at(
        root(),
        method::BOOSTS_INITIAL_JOINED,
        response.body.clone(),
        1101,
        RICH,
    ));
    let mut stranger = response_call.clone();
    stranger.from = Caller::Internal(avm(f.wallet));
    assert_eq!(refused(&pending, stranger), status::UNAUTHORIZED);
    let mut fake_callback = f.credit_call(at(
        root(),
        method::ROOT_LEVEL_TRANSITION,
        (effective, level).to_body(),
        1101,
        RICH,
    ));
    fake_callback.callback = Some(CallbackHeader {
        cause_address: avm(f.boosts),
        cause_msg_hash: [1; 32],
        status_code: 0,
    });
    assert_eq!(refused(&pending, fake_callback), status::UNAUTHORIZED);
    let confirmed = call(&pending, response_call.clone());
    assert_eq!(confirmed.status_code, 0);
    let confirmed = testing::applied(&pending, &confirmed);
    assert_eq!(refused(&confirmed, response_call), status::UNAUTHORIZED);
    let repeated = call(
        &confirmed,
        f.credit_call(at(
            wallet(),
            method::BOOSTS_COUNTS,
            counts(3, 0),
            1102,
            RICH,
        )),
    );
    assert!(sent(&repeated, method::ROOT_LEVEL_TRANSITION).is_empty());
    let confirmed = testing::applied(&confirmed, &repeated);
    let (early, dropped) = ok(
        &confirmed,
        f.credit_call(at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 100),
            1999,
            RICH,
        )),
    );
    assert!(sent(&dropped, method::ROOT_GET_TAP).is_empty());
    assert_eq!(
        testing::field(
            dropped
                .event_intents
                .iter()
                .find(|e| e.event_name == event::DROPPED)
                .unwrap(),
            "reason"
        ),
        Some(dropped::NO_EFFECTIVE_LEVEL.into())
    );
    let (worked, sale) = ok(
        &early,
        f.credit_call(at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(2, 100),
            2000,
            RICH,
        )),
    );
    let tap = sent(&sale, method::ROOT_GET_TAP)[0];
    let (root_raw, accepted) = root_receive_effect_from(&root_raw, tap, 2000, f.boosts);
    assert_eq!(accepted.status_code, 0);
    let root = mining_root::State::from_bytes(&root_raw).unwrap();
    assert_eq!(root.levels.iter().sum::<i64>(), 1);
    let work = root.taps.iter().find(|e| e.epoch == 2000).unwrap();
    assert!(work.coefficients[0] > 0);
    assert_eq!(work.taps[0], 100);
    let (_, claim) = ok(
        &worked,
        f.credit_call(at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            4001,
            RICH,
        )),
    );
    let request = sent(&claim, method::ROOT_TAP_REWARD)[0];
    let mut c = paying(
        Call::new(
            request.destination,
            Caller::Internal(avm(f.boosts)),
            request.method_id,
            request.body.clone(),
            NOW,
        ),
        &request.extra,
    );
    c.seq_no = 4001;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    let raw = testing::raw_input(&root_raw, &c);
    let (paid, minted) =
        <mining_root::MiningRoot as avm_contract_sdk::MintContract>::process_mint_message(
            decode_message_input(&raw).unwrap(),
        );
    assert_eq!(paid.status_code, 0);
    assert_eq!(minted.len(), 1);
    assert!(minted[0].amount > 0);
    assert!(minted[0].amount <= work.basic_reward);
}

#[test]
fn constructor_key_is_immutable_and_old_count_forms_are_refused() {
    let raw = fresh();
    let old = common::abi_bytes(&counts(1, 0)[4..28]);
    assert_eq!(
        refused(&raw, at(wallet(), method::BOOSTS_COUNTS, old, 10, RICH)),
        status::MALFORMED
    );
    let output = call(
        &raw,
        at(wallet(), method::BOOSTS_COUNTS, counts(1, 0), 10, RICH),
    );
    assert_eq!(output.status_code, 0);
    assert!(sent(&output, method::ROOT_LEVEL_TRANSITION).is_empty());
    let st = state(&testing::applied(&raw, &output));
    assert_eq!((st.offers, st.wallet_key), (1, Some(KEY)));
    let wrong = BoostsCounts {
        wallet_key: [9; 32],
        ..BoostsCounts::from_body(&counts(1, 0)).unwrap()
    };
    assert_eq!(
        refused(
            &raw,
            at(wallet(), method::BOOSTS_COUNTS, wrong.to_body(), 10, RICH)
        ),
        status::UNAUTHORIZED
    );
    assert_eq!(
        refused(
            &raw,
            at(a(8), method::BOOSTS_COUNTS, counts(1, 0), 10, RICH)
        ),
        status::UNAUTHORIZED
    );
}

#[test]
fn providerless_paid_work_is_refused_and_current_counts_do_not_join_again() {
    let raw = fresh();
    for funding in [0, RICH] {
        let notice = call(
            &raw,
            at(wallet(), method::BOOSTS_COUNTS, counts(1, 0), 10, funding),
        );
        assert_eq!(notice.status_code, 0);
        assert!(notice.outbound_intents.is_empty());
        assert_eq!(
            state(&testing::applied(&raw, &notice)).wallet_key,
            Some(KEY)
        );
    }
    let body = delivery_body(1, 100);
    let old = common::abi_bytes(&body[4..body.len() - 32]);
    assert_eq!(
        refused(&raw, at(wallet(), method::BOOSTS_PAID, old, 11, RICH)),
        status::MALFORMED
    );
}

#[test]
fn first_portion_after_purchase_uses_shared_cut_and_delayed_native_result() {
    let mut root_state = fresh_root();
    root_state.levels[0] = 1;
    root_state.levels[89] = 1;
    root_state.reward.reward_adjustment = 1000;
    root_state.reward.calc_reward_num = 1;
    let other_key = [66; 32];
    let other = k1::boosts(&shared(), &k1::wallet(&shared(), &other_key));
    let mut c = Call::new(
        avm(root()),
        Caller::Internal(avm(other)),
        method::ROOT_GET_TAP,
        TapInput {
            amount: 100,
            epoch: 0,
            level: 0,
            wallet_key: other_key,
            provider: PROVIDER,
            code: [8; 32],
        }
        .to_body(),
        NOW,
    );
    c.seq_no = 10;
    c.value = vec![(SHELL_CURRENCY_ID, ROOT_FEE)];
    let cut = testing::call::<mining_root::MiningRoot>(&root_state.to_bytes(), c);
    assert_eq!(cut.status_code, 0);
    let initial = testing::state(&cut);
    let original = mining_root::State::from_bytes(&initial).unwrap().taps[0].clone();
    assert_eq!(original.coefficients[90], 0);
    let start = installed(89, u128::MAX / 2);
    // Buy does not await Root: visible board changes immediately, reward assignment stays.
    let moved = call(&start, buy_at(89, 1, NOW, 11));
    let pending = testing::applied(&start, &moved);
    assert_eq!(
        (state(&pending).level, state(&pending).root_level),
        (90, Some(89))
    );
    let (worked, paid) = deliver(&pending, 1, 100, 12);
    let tap = sent(&paid, method::ROOT_GET_TAP)[0];
    assert_eq!(TapInput::from_body(&tap.body).unwrap().level, 89);
    let (root_raw, _) = root_receive_effect(&initial, tap, 12);
    // Transition is received late, over a different thread's logical sequence jump.
    let transition = sent(&moved, method::ROOT_LEVEL_TRANSITION)[0];
    let (root_raw, result) = root_receive_effect(&root_raw, transition, 1100);
    assert_eq!(
        <(u64, u8)>::from_body(&result.callback_result_body).unwrap(),
        (2000, 90)
    );
    let (wait, dropped) = deliver(&worked, 2, 100, 1101);
    assert!(sent(&dropped, method::ROOT_GET_TAP).is_empty());
    assert!(names(&dropped).contains(&event::DROPPED));
    let confirmed = confirm_level(&wait, 2000, 90, 1200, 0);
    let confirmed = testing::applied(&wait, &confirmed);
    let (old_epoch, paid) = deliver(&confirmed, 3, 200, 1201);
    let tap = sent(&paid, method::ROOT_GET_TAP)[0];
    assert_eq!(TapInput::from_body(&tap.body).unwrap().level, 89);
    let (root_raw, _) = root_receive_effect(&root_raw, tap, 1201);
    let (_, paid) = deliver(&old_epoch, 4, 300, 2001);
    let tap = sent(&paid, method::ROOT_GET_TAP)[0];
    assert_eq!(TapInput::from_body(&tap.body).unwrap().level, 90);
    let (root_raw, _) = root_receive_effect(&root_raw, tap, 2001);
    let after = mining_root::State::from_bytes(&root_raw).unwrap();
    let old = after.taps.iter().find(|e| e.epoch == 0).unwrap();
    assert_eq!(old.coefficients, original.coefficients);
    assert_eq!(old.taps[89], 100);
    let next = after.taps.iter().find(|e| e.epoch == 2000).unwrap();
    assert!(next.coefficients[90] > 0);
    assert_eq!(next.taps[90], 300);
}

#[test]
fn pending_changes_collapse_after_callback_and_withdraw_keeps_epoch_level() {
    let mut st = state(&installed(89, u128::MAX / 2));
    st.locked = 900;
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let mut root_state = fresh_root();
    root_state.levels[89] = 1;
    root_state.total_locked = 900;
    let root_raw = root_state.to_bytes();
    let first = call(&raw, buy_at(89, 1, NOW, 11));
    let pending = testing::applied(&raw, &first);
    let second = call(&pending, buy_at(90, 1, NOW, 12));
    let pending = testing::applied(&pending, &second);
    assert_eq!(state(&pending).level, 91);
    assert!(sent(&second, method::ROOT_LEVEL_TRANSITION).is_empty());
    let level_event = second
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    assert_eq!(testing::field(level_event, "root_sent"), Some(0));
    let replay = call(&pending, buy_at(90, 1, NOW, 12));
    let replay_event = replay
        .event_intents
        .iter()
        .find(|e| e.event_name == event::PURCHASE_REPLAYED)
        .unwrap();
    assert_eq!(replay_event.fields_binary, level_event.fields_binary);
    assert!(sent(&replay, method::ROOT_LEVEL_TRANSITION).is_empty());
    let third = call(&pending, buy_at(91, 1, NOW, 13));
    assert_eq!(third.status_code, 0);
    assert!(sent(&third, method::ROOT_LEVEL_TRANSITION).is_empty());
    let pending = testing::applied(&pending, &third);
    assert_eq!(state(&pending).level, 92);
    let withdraw = call(
        &pending,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 14, RICH),
    );
    let pending = testing::applied(&pending, &withdraw);
    assert_eq!((state(&pending).level, state(&pending).locked), (0, 0));
    assert_eq!(sent(&withdraw, method::RECEIVE)[0].extra[0].amount, 900);
    assert!(sent(&withdraw, method::ROOT_LEVEL_TRANSITION).is_empty());
    let rebuy = call(&pending, buy_generation(1, 0, 1, NOW, 14));
    let pending = testing::applied(&pending, &rebuy);
    assert_eq!(state(&pending).level, 1);
    assert!(sent(&rebuy, method::ROOT_LEVEL_TRANSITION).is_empty());
    let (pending, paid) = deliver(&pending, 1, 100, 15);
    assert_eq!(
        TapInput::from_body(&sent(&paid, method::ROOT_GET_TAP)[0].body)
            .unwrap()
            .level,
        89
    );
    let (root_raw, result) = root_receive_effect(
        &root_raw,
        sent(&first, method::ROOT_LEVEL_TRANSITION)[0],
        16,
    );
    assert_eq!(
        <(u64, u8)>::from_body(&result.callback_result_body).unwrap(),
        (1000, 90)
    );
    let confirm = confirm_level(&pending, 1000, 90, 17, 0);
    let pending = testing::applied(&pending, &confirm);
    let final_move = sent(&confirm, method::ROOT_LEVEL_TRANSITION)[0];
    let v = EpochLevelUpdate::from_body(&final_move.body).unwrap().0;
    assert_eq!((v.old_level, v.new_level, v.unlocked), (90, 1, 900));
    let (root_raw, result) = root_receive_effect(&root_raw, final_move, 18);
    assert_eq!(
        <(u64, u8)>::from_body(&result.callback_result_body).unwrap(),
        (1000, 1)
    );
    let confirm = confirm_level(&pending, 1000, 1, 19, 0);
    let confirmed = testing::applied(&pending, &confirm);
    assert!(sent(&confirm, method::ROOT_LEVEL_TRANSITION).is_empty());
    let root = mining_root::State::from_bytes(&root_raw).unwrap();
    assert_eq!(
        (
            root.levels[89],
            root.levels[90],
            root.levels[1],
            root.total_locked
        ),
        (0, 0, 1, 0)
    );
    let (_, paid) = deliver(&confirmed, 2, 100, 1001);
    assert_eq!(
        TapInput::from_body(&sent(&paid, method::ROOT_GET_TAP)[0].body)
            .unwrap()
            .level,
        1
    );
}

#[test]
fn a_state_without_confirmed_membership_layout_is_refused() {
    let (raw, _) = deliver(&installed(89, 0), 1, 100, 11);
    let mut st = state(&raw);
    st.membership = None;
    let mut old = vec![ROLE_BOOSTS];
    st.encode(&mut old);
    assert!(BoostsState::from_bytes(&old[1..]).is_err());
    assert_eq!(
        refused(
            &old,
            at(
                wallet(),
                method::BOOSTS_PAID,
                delivery_body(2, 200),
                12,
                RICH
            )
        ),
        status::MALFORMED
    );
}

#[test]
fn pending_zero_custody_purchase_cannot_be_reset_without_funding_its_correction() {
    let raw = installed(0, 20_000);
    let buy = call(&raw, buy_at(0, 1, NOW, 11));
    let raw = testing::applied(&raw, &buy);
    let reset = at(
        wallet(),
        method::BOOSTS_WITHDRAW,
        Vec::new(),
        12,
        MEMBERSHIP_ROUTE - 1,
    );
    assert_eq!(refused(&raw, reset), status::NOT_COVERED);
    let reset = at(
        wallet(),
        method::BOOSTS_WITHDRAW,
        Vec::new(),
        12,
        MEMBERSHIP_ROUTE,
    );
    let out = call(&raw, reset);
    let raw = testing::applied(&raw, &out);
    assert_eq!((state(&raw).level, state(&raw).root_level), (0, Some(0)));
    assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    assert_eq!(membership_routes_needed(&state(&raw)), 1);
    let confirm = confirm_level(&raw, 1000, 1, 13, 0);
    let update =
        EpochLevelUpdate::from_body(&sent(&confirm, method::ROOT_LEVEL_TRANSITION)[0].body)
            .unwrap()
            .0;
    assert_eq!((update.old_level, update.new_level), (1, 0));
}

#[test]
fn definitive_membership_refusal_preserves_custody_and_retries_only_the_root_delta() {
    let mut st = state(&installed(1, 20_000));
    st.locked = 900;
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let draw = call(
        &raw,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 11, RICH),
    );
    let raw = testing::applied(&raw, &draw);
    assert_eq!(sent(&draw, method::RECEIVE)[0].extra[0].amount, 900);
    // An old Root rejects the disjoint epoch-aware wire as malformed.
    let rejected = confirm_level(&raw, 0, 0, 12, status::MALFORMED);
    let raw = testing::applied(&raw, &rejected);
    let st = state(&raw);
    assert_eq!(st.locked, 0);
    assert_eq!(st.membership.as_ref().unwrap().unlocked, 900);
    assert_eq!(membership_routes_needed(&st), 1);
    assert_eq!(keep(&st), MEMBERSHIP_ROUTE);
    // Forged sender with callback-looking metadata cannot consume the obligation.
    let mut forged = at(
        wallet(),
        method::ROOT_LEVEL_TRANSITION,
        (1000u64, 0u8).to_body(),
        13,
        RICH,
    );
    forged.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code: 0,
    });
    assert_eq!(refused(&raw, forged), status::UNAUTHORIZED);
    let retry = call(
        &raw,
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            14,
            MEMBERSHIP_ROUTE,
        ),
    );
    let retry_raw = testing::applied(&raw, &retry);
    assert!(sent(&retry, method::RECEIVE).is_empty());
    let update = EpochLevelUpdate::from_body(&sent(&retry, method::ROOT_LEVEL_TRANSITION)[0].body)
        .unwrap()
        .0;
    assert_eq!(
        (update.old_level, update.new_level, update.unlocked),
        (1, 0, 900)
    );
    let mut root_state = fresh_root();
    root_state.levels[1] = 1;
    root_state.total_locked = 900;
    let (root_raw, result) = root_receive_effect(
        &root_state.to_bytes(),
        sent(&retry, method::ROOT_LEVEL_TRANSITION)[0],
        15,
    );
    assert_eq!(
        <(u64, u8)>::from_body(&result.callback_result_body).unwrap(),
        (1000, 0)
    );
    let confirm = confirm_level(&retry_raw, 1000, 0, 16, 0);
    let raw = testing::applied(&retry_raw, &confirm);
    assert_eq!(state(&raw).membership.unwrap().unlocked, 0);
    assert_eq!(
        mining_root::State::from_bytes(&root_raw)
            .unwrap()
            .total_locked,
        0
    );
    assert!(sent(&confirm, method::ROOT_LEVEL_TRANSITION).is_empty());
}

/// Component WASM receipt replays, including native callback wire framing.
/// No network or provider inputs are needed.
#[test]
fn export_epoch_membership_wasm_vectors_when_requested() {
    let Some(dir) = std::env::var_os("TEE_EPOCH_WASM_VECTORS") else {
        return;
    };
    fn vector<C: Contract>(
        name: &str,
        state: &[u8],
        c: &Call,
        request: bool,
        expected_failure: Option<u32>,
        paid_callback: bool,
    ) -> String {
        let mut raw = testing::raw_input(state, c);
        let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
        let msg = length_at + 4;
        let reserve = if paid_callback { 1u128 } else { MINING_FUEL };
        raw[msg + 16..msg + 32].copy_from_slice(&reserve.to_le_bytes());
        let added = if request {
            raw[msg + 1] |= 4;
            method::ROOT_LEVEL_TRANSITION.to_le_bytes().to_vec()
        } else if let Some(header) = c.callback {
            raw[msg + 1] |= 1;
            let mut bytes = header.cause_msg_hash.to_vec();
            bytes.extend_from_slice(&header.cause_address.dapp_id);
            bytes.extend_from_slice(&header.cause_address.account_id);
            bytes.extend_from_slice(&header.status_code.to_le_bytes());
            bytes
        } else {
            Vec::new()
        };
        let len = u32::from_le_bytes(raw[length_at..msg].try_into().unwrap()) + added.len() as u32;
        raw[length_at..msg].copy_from_slice(&len.to_le_bytes());
        raw.splice(msg + 176..msg + 176, added);
        let output = if let Some(code) = expected_failure {
            MessageOutput::failure(code)
        } else {
            C::process_message(
                decode_message_input(&raw).unwrap_or_else(|e| panic!("{name}: {e:?}")),
            )
        };
        assert_eq!(output.status_code, expected_failure.unwrap_or(0), "{name}");
        let encoded = encode_message_output(&output).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let budget = if paid_callback {
            1_000_000
        } else {
            1_031_871_955
        };
        let payment = if paid_callback {
            ",\"memory_payment\":{\"reserve_shells\":\"1\",\"route\":\"paid\",\"remainder\":\"burn\"}"
        } else {
            ""
        };
        format!("{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":{budget},\"output_cap\":1048576,\"direct\":true{payment}}}\n",hex(&raw),hex(&encoded))
    }
    let mut root_state = fresh_root();
    root_state.levels[89] = 1;
    let raw = installed(89, u128::MAX / 2);
    let bought = call(&raw, buy_at(89, 1, NOW, 11));
    let pending = testing::applied(&raw, &bought);
    let effect = sent(&bought, method::ROOT_LEVEL_TRANSITION)[0];
    let mut c = paying(
        Call::new(
            effect.destination,
            Caller::Internal(avm(me())),
            effect.method_id,
            effect.body.clone(),
            NOW,
        ),
        &effect.extra,
    );
    c.seq_no = 7100; // seven retained cuts from a previously untouched gap
    let rv = vector::<mining_root::MiningRoot>(
        "root-epoch-jump-native-confirmation",
        &root_state.to_bytes(),
        &c,
        true,
        None,
        false,
    );
    let (root_raw, output) = root_receive_effect(&root_state.to_bytes(), effect, 7100);
    assert_eq!(
        <(u64, u8)>::from_body(&output.callback_result_body).unwrap(),
        (8000, 90)
    );
    c.seq_no = 8100;
    c.method = method::ROOT_GET_TAP;
    c.body = TapInput {
        amount: 100,
        epoch: 8000,
        level: 90,
        wallet_key: KEY,
        provider: PROVIDER,
        code: [8; 32],
    }
    .to_body();
    let mut rv = rv
        + &vector::<mining_root::MiningRoot>(
            "root-late-epoch-cut-tap",
            &root_raw,
            &c,
            false,
            None,
            false,
        );
    // Native callback on the Boosts, with and without a definitive error.
    let mut c = at(
        root(),
        method::ROOT_LEVEL_TRANSITION,
        (8000u64, 90u8).to_body(),
        7200,
        RICH,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code: 0,
    });
    let mut bv = vector::<Boosts>(
        "boosts-delayed-native-confirmation",
        &pending,
        &c,
        false,
        None,
        false,
    );
    c.callback.as_mut().unwrap().status_code = status::NOT_COVERED;
    c.body = Vec::new();
    bv += &vector::<Boosts>(
        "boosts-definitive-native-refusal",
        &pending,
        &c,
        false,
        None,
        false,
    );
    // The constructor joins without any preceding offer, purchase or work.
    let joined = deploy_by(Caller::Internal(avm(wallet())));
    let pending = testing::state(&joined);
    let c = at(wallet(), method::BOOSTS_COUNTS, counts(1, 0), 11, RICH);
    bv += &vector::<Boosts>(
        "offer-keeps-initial-join-pending",
        &pending,
        &c,
        false,
        None,
        false,
    );
    let offered = call(&pending, c);
    let pending = testing::applied(&pending, &offered);
    let repeated = at(wallet(), method::BOOSTS_COUNTS, counts(2, 0), 12, RICH);
    bv += &vector::<Boosts>(
        "repeated-offer-pending",
        &pending,
        &repeated,
        false,
        None,
        false,
    );
    let join = sent(&joined, method::ROOT_INITIAL_JOIN)[0];
    let mut c = paying(
        Call::new(
            join.destination,
            Caller::Internal(avm(me())),
            join.method_id,
            join.body.clone(),
            NOW,
        ),
        &join.extra,
    );
    c.seq_no = 1100;
    c.balance = c.value.clone();
    rv += &vector::<mining_root::MiningRoot>(
        "constructor-root-join",
        &fresh_root().to_bytes(),
        &c,
        false,
        None,
        false,
    );
    let c = at(
        root(),
        method::BOOSTS_INITIAL_JOINED,
        (2000u64, 0u8).to_body(),
        1101,
        RICH,
    );
    bv += &vector::<Boosts>(
        "constructor-root-confirmation",
        &pending,
        &c,
        false,
        None,
        false,
    );
    let dir = std::path::PathBuf::from(dir);
    std::fs::write(dir.join("root-membership.jsonl"), core::mem::take(&mut rv)).unwrap();
    std::fs::write(dir.join("boosts-membership.jsonl"), bv).unwrap();
    let mut paid = String::new();
    for (reports, active, pend, mode) in [
        (193, 65, 65, StateOutputMode::FullReplace),
        (1024, 67, 65, StateOutputMode::FullReplace),
        (2048, 5000, 1000, StateOutputMode::DataPatchList),
        (2048, 18_701, 18_680, StateOutputMode::DataPatchList),
    ] {
        for joining in [false, true] {
            for success in [false, true] {
                let raw =
                    callback_state_raw(&large_level_callback_state(reports, active, pend, joining));
                paid += &vector::<Boosts>(
                    &format!("callback-{}bytes-join{joining}-ok{success}", raw.len()),
                    &raw,
                    &level_result_call(mode, success, RICH),
                    false,
                    None,
                    true,
                );
            }
        }
    }
    // The ordinary initial response is just as bounded as native callback
    // processing, even after deferred migration/custody and large state.
    let mut large = large_level_callback_state(2048, 18_701, 18_680, true);
    large.membership.as_mut().unwrap().pending = Some(PendingLevel {
        initial_join: true,
        sent_epoch: 1000,
        level: 0,
        unlocked: 0,
        imported: 0,
    });
    let raw = callback_state_raw(&large);
    let mut c = at(
        root(),
        method::BOOSTS_INITIAL_JOINED,
        (8000u64, 0u8).to_body(),
        7200,
        RICH,
    );
    c.mode = StateOutputMode::DataPatchList;
    paid += &vector::<Boosts>(
        "initial-ordinary-reply-max-state",
        &raw,
        &c,
        false,
        None,
        true,
    );
    std::fs::write(dir.join("boosts-level-callback-paid.jsonl"), paid).unwrap();
    // Current production entrypoints reject the retired test-release layouts.
    let root_raw = fresh_root().to_bytes();
    let receive = Call::new(
        avm(root()),
        Caller::Internal(avm(me())),
        method::ROOT_GET_TAP,
        TapInput {
            amount: 1,
            epoch: 0,
            level: 0,
            wallet_key: KEY,
            provider: PROVIDER,
            code: [8; 32],
        }
        .to_body(),
        NOW,
    );
    let mut cases = Vec::new();
    let mut old = root_raw.clone();
    old[0] &= !0x80;
    cases.push(("root-without-votes-role", old));
    let mut old = root_raw.clone();
    old.drain(353..385);
    cases.push(("root-with-320-byte-package-vector", old));
    let mut old = root_raw.clone();
    old[0] |= 0x40;
    old.splice(385..385, [0x62; 32]);
    cases.push(("root-with-explicit-root-metadata", old));
    for (name, marker) in [
        ("root-without-reward-readiness", b"RCFG"),
        ("root-without-population-cuts", b"PCUT"),
    ] {
        let at = root_raw.windows(4).position(|w| w == marker).unwrap();
        cases.push((name, root_raw[..at].to_vec()));
    }
    let mut rejected = String::new();
    for (name, raw) in cases {
        rejected += &vector::<mining_root::MiningRoot>(
            name,
            &raw,
            &receive,
            false,
            Some(status::MALFORMED),
            false,
        );
    }
    std::fs::write(dir.join("root-old-layout-rejection.jsonl"), rejected).unwrap();
}

pub(super) fn large_level_callback_state(
    reports: usize,
    active: usize,
    pending_votes: usize,
    joining: bool,
) -> BoostsState {
    let mut st = state(&installed(90, 0));
    st.level = 1; // queued commercial change, including withdrawal
    st.root_level = if joining { None } else { Some(89) };
    st.locked = 0;
    st.membership = Some(Membership {
        previous: if joining {
            None
        } else {
            Some(EffectiveLevel {
                epoch: 0,
                level: 88,
            })
        },
        effective: if joining {
            None
        } else {
            Some(EffectiveLevel {
                epoch: 1000,
                level: 89,
            })
        },
        pending: Some(PendingLevel {
            initial_join: false,
            sent_epoch: 1000,
            level: 90,
            unlocked: if joining { 0 } else { 900 },
            imported: if joining { 900 } else { 0 },
        }),
        unlocked: 100,
        imported: 0,
    });
    st.migration = Some(migration::Migration {
        key: None,
        phase: migration::Phase::Cancelled,
    });
    let work = Work {
        level: 89,
        amount: 100,
        provider: PROVIDER,
    };
    st.taps = vec![work; reports.min(MAX_EPOCH_PORTIONS)];
    st.old_taps = vec![work; reports.saturating_sub(MAX_EPOCH_PORTIONS)];
    if !st.taps.is_empty() {
        st.taps_code = [8; 32];
    }
    if !st.old_taps.is_empty() {
        st.old_taps_code = [8; 32];
    }
    st.votes = (0..active)
        .map(|id| VoteRecord {
            id: id as u64,
            proposal: a(41),
            choice: CHOICE_YES,
            locked: 1,
            free: 0,
        })
        .collect();
    st.pending_votes = (0..pending_votes)
        .map(|id| PendingVote {
            record: VoteRecord {
                id: (id + active) as u64,
                proposal: a(42),
                choice: CHOICE_NO,
                locked: 1,
                free: 0,
            },
            reclaim: false,
            callback_id: 10_000 + id as u64,
        })
        .collect();
    st
}

pub(super) fn callback_state_raw(st: &BoostsState) -> Vec<u8> {
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    raw
}

fn level_result_call(mode: StateOutputMode, success: bool, balance: u128) -> Call {
    let mut c = at(
        root(),
        method::ROOT_LEVEL_TRANSITION,
        if success {
            (2000u64, 90u8).to_body()
        } else {
            Vec::new()
        },
        1100,
        balance,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: avm(me()),
        status_code: if success { 0 } else { status::NOT_COVERED },
    });
    c.mode = mode;
    c.fuel = 1;
    if !success {
        c.body.clear();
    } // native failure has no ABI body
    c
}

#[test]
fn level_callback_only_patches_membership_and_confirmed_level_on_large_states() {
    for (reports, active, pending_votes, mode) in [
        (193, 65, 65, StateOutputMode::FullReplace),
        (1024, 67, 65, StateOutputMode::FullReplace),
        (2048, 5000, 1000, StateOutputMode::DataPatchList),
        (2048, 18_701, 18_680, StateOutputMode::DataPatchList),
    ] {
        for joining in [false, true] {
            for success in [false, true] {
                let mut st = large_level_callback_state(reports, active, pending_votes, joining);
                let raw = callback_state_raw(&st);
                assert!(raw.len() <= common::MAX_STATE_BYTES);
                if mode == StateOutputMode::FullReplace {
                    assert!(raw.len() < 65_536);
                }
                let c = level_result_call(mode, success, RICH);
                let out = testing::call::<Boosts>(&raw, c);
                assert_eq!(
                    out.status_code, 0,
                    "{reports} {active} {pending_votes} {joining} {success}"
                );
                // Construct the exact intended state directly; do not invoke the
                // deliberately expensive canonical full-state vote validator.
                let m = st.membership.as_mut().unwrap();
                let pending = m.pending.take().unwrap();
                if success {
                    st.root_level = Some(90);
                    m.confirm(EffectiveLevel {
                        epoch: 2000,
                        level: 90,
                    });
                    // The queued final delta is immediately dispatched, unchanged.
                    let update = EpochLevelUpdate::from_body(
                        &sent(&out, method::ROOT_LEVEL_TRANSITION)[0].body,
                    )
                    .unwrap()
                    .0;
                    assert_eq!(
                        (update.old_level, update.new_level, update.unlocked),
                        (90, 1, 100)
                    );
                    assert!(!update.join);
                    m.unlocked = 0;
                    m.pending = Some(PendingLevel {
                        initial_join: false,
                        sent_epoch: 1000,
                        level: 1,
                        unlocked: 100,
                        imported: 0,
                    });
                } else {
                    m.unlocked += pending.unlocked;
                    m.imported += pending.imported;
                    assert!(out.outbound_intents.is_empty());
                }
                if let Some(StateUpdate::DataPatchList(patches)) = &out.state_update {
                    assert!(patches.len() <= 2);
                    assert!(patches.iter().map(|p| p.new_bytes.len()).sum::<usize>() <= 100);
                }
                assert_eq!(testing::applied(&raw, &out), callback_state_raw(&st));
            }
        }
    }
}

#[test]
fn empty_legacy_success_cannot_consume_or_retry_an_uncertain_delta() {
    let st = large_level_callback_state(0, 0, 0, false);
    let raw = callback_state_raw(&st);
    let mut c = level_result_call(StateOutputMode::FullReplace, true, RICH);
    c.body = Vec::new();
    let out = testing::call::<Boosts>(&raw, c);
    assert_eq!(out.status_code, status::MALFORMED);
    assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    let follow = call(
        &raw,
        at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 3000, RICH),
    );
    assert!(sent(&follow, method::ROOT_LEVEL_TRANSITION).is_empty());
    assert_eq!(
        state(&testing::applied(&raw, &follow)).membership,
        st.membership
    );
}

#[test]
fn level_callback_does_not_rewrite_unrelated_native_vote_tombstones() {
    let st = large_level_callback_state(2048, 2, 1, false);
    let mut raw = callback_state_raw(&st);
    let (start, count) = pending_array(&raw).unwrap();
    assert_eq!(count, 1);
    let kind = start + VoteRecord::BYTES;
    raw[kind] = 2; // terminal vote rejection, already restored by native callback
    let callback = level_result_call(StateOutputMode::DataPatchList, true, RICH);
    let out = testing::call::<Boosts>(&raw, callback);
    let next = testing::applied(&raw, &out);
    assert_eq!(next[kind], 2);
    let patches = match out.state_update.unwrap() {
        StateUpdate::DataPatchList(p) => p,
        _ => panic!("patch list required"),
    };
    assert!(patches
        .iter()
        .all(|p| !(p.offset as usize <= kind && kind < p.offset as usize + p.old_len as usize)));
}

#[test]
fn custody_only_callback_keeps_confirmed_epoch_cuts_and_does_not_drop_work() {
    let mut st = state(&installed(90, 0));
    let membership = st.membership.as_mut().unwrap();
    membership.previous = Some(EffectiveLevel {
        epoch: 1000,
        level: 89,
    });
    membership.effective = Some(EffectiveLevel {
        epoch: 2000,
        level: 90,
    });
    membership.pending = Some(PendingLevel {
        initial_join: false,
        sent_epoch: 2000,
        level: 90,
        unlocked: 7,
        imported: 0,
    });
    let raw = [vec![ROLE_BOOSTS], st.to_bytes()].concat();
    // The pending Root custody update is not a population change. Retain the
    // previous cut as well as today's confirmed level across many epochs.
    assert_eq!(membership_level(&raw, 1000), Some(89));
    assert_eq!(membership_level(&raw, 3000), Some(90));
    let (worked, output) = deliver(&raw, 1, 100, 3100);
    assert_eq!(sent(&output, method::ROOT_GET_TAP).len(), 1);
    assert_eq!(state(&worked).taps.last().unwrap().level, 90);
    let result = confirm_level(&worked, 4000, 90, 3101, 0);
    assert_eq!(result.status_code, 0);
    let confirmed = testing::applied(&worked, &result);
    let m = state(&confirmed).membership.unwrap();
    assert_eq!(
        m.previous,
        Some(EffectiveLevel {
            epoch: 1000,
            level: 89
        })
    );
    assert_eq!(
        m.effective,
        Some(EffectiveLevel {
            epoch: 2000,
            level: 90
        })
    );
    assert!(m.pending.is_none());
}

fn membership_level(raw: &[u8], epoch: u64) -> Option<u8> {
    state(raw).membership.unwrap().level_at(epoch)
}

#[test]
fn constructor_metadata_and_initial_route_funding_are_exact() {
    let mut c = deploy_call(Caller::Internal(avm(wallet())), &k1::boosts_init(&shared()));
    let required =
        ROOT_FEE + tee_market_api::ROOT_INITIAL_JOIN_ROUTE + tee_market_api::BOOSTS_INIT_ROUTE;
    c.balance = vec![(SHELL_CURRENCY_ID, required - 1)];
    let refused = testing::init::<Boosts>(c.clone());
    assert_eq!(refused.status_code, status::NOT_COVERED);
    assert!(refused.state_update.is_none() && refused.outbound_intents.is_empty());
    c.balance[0].1 = required;
    let out = testing::init::<Boosts>(c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    assert!(out.callback_intents.is_empty());
    let j = &out.outbound_intents[0];
    assert_eq!(
        j.extra,
        common::shell(ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE)
    );
    assert_eq!(j.fuel_fee_shells, tee_market_api::ROOT_INITIAL_JOIN_FUEL);
    let original = envelope(
        shared().ids.packages.boosts,
        wallet().account_id(),
        &k1::boosts_salt(),
        &k1::boosts_init(&shared()),
    );
    for invalid in [
        original.clone(),
        with_metadata(
            original.clone(),
            &[("wallet_key", EventValue::Data(vec![7; 31]))],
        ),
        with_metadata(
            original.clone(),
            &[("wallet_key", EventValue::Text("not a key".into()))],
        ),
        with_metadata(
            original.clone(),
            &[
                ("wallet_key", EventValue::Data(KEY.to_vec())),
                ("wallet_key", EventValue::Data(KEY.to_vec())),
            ],
        ),
        with_metadata(
            original.clone(),
            &[("other", EventValue::Data(KEY.to_vec()))],
        ),
    ] {
        c.body = invalid;
        let refused = testing::init::<Boosts>(c.clone());
        assert_eq!(refused.status_code, status::MALFORMED);
        assert!(refused.state_update.is_none() && refused.outbound_intents.is_empty());
    }
    let mut root_call = paying(
        Call::new(
            j.destination,
            Caller::Internal(avm(me())),
            j.method_id,
            j.body.clone(),
            NOW,
        ),
        &j.extra,
    );
    let root_raw = fresh_root().to_bytes();
    root_call.balance = root_call.value.clone();
    root_call.value[0].1 -= 1;
    let refused = testing::call::<mining_root::MiningRoot>(&root_raw, root_call.clone());
    assert_eq!(refused.status_code, status::NOT_COVERED);
    assert!(refused.state_update.is_none() && refused.outbound_intents.is_empty());
    root_call.value[0].1 += 1;
    root_call.from = Caller::Internal(avm(a(9)));
    let refused = testing::call::<mining_root::MiningRoot>(&root_raw, root_call.clone());
    assert_eq!(refused.status_code, status::UNAUTHORIZED);
    assert!(refused.state_update.is_none() && refused.outbound_intents.is_empty());
    root_call.from = Caller::Internal(avm(me()));
    root_call.body = [9u8; 32].to_body();
    let refused = testing::call::<mining_root::MiningRoot>(&root_raw, root_call);
    assert_eq!(refused.status_code, status::UNAUTHORIZED);
}

/// Boosts (O): an epoch keeps the level that the Root had confirmed for it, also after a failed
/// Series IV attempt has reset the level; the reset level counts from the next epoch, once the Root
/// has confirmed it.
#[test]
fn an_epoch_keeps_its_first_level_after_a_reset() {
    let portion = |out: &MessageOutput| {
        let paid = TapInput::from_body(&sent(out, method::ROOT_GET_TAP)[0].body).unwrap();
        (paid.epoch, paid.level, paid.amount)
    };
    let (s, first) = deliver(&installed(73, 1_000_000), 1, 1_000, 11);
    assert_eq!(portion(&first), (0, 73, 1_000));

    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[1] = (72_000, 500_000_000, 72);
    let read = (
        catalog(),
        class,
        vec![(class, pack_series(&terms).to_vec())],
    );
    let mut c = buy_at(73, 1, NOW, 12);
    c.rand = attempt_rand(&c, 0, 73, 500_000_000, false);
    let lost = with_reads(&s, &c, std::slice::from_ref(&read));
    assert_eq!(lost.status_code, 0);
    let s = testing::state(&lost);
    assert_eq!(state(&s).level, 72);

    let (s, second) = deliver(&s, 2, 500, 13);
    assert_eq!(portion(&second), (0, 73, 500));
    let confirmed = confirm_level(&s, 1000, 72, 14, 0);
    let s = testing::applied(&s, &confirmed);
    let (s, next) = deliver(&s, 3, 250, 1001);
    assert_eq!(portion(&next), (1000, 72, 250));
    assert_eq!(state(&s).old_taps.iter().map(|w| w.level).max(), Some(73));
}

/// Boosts (O): portions recorded before with several levels in one epoch keep them, and each later
/// portion of that epoch has the level that the Root confirmed for it.
#[test]
fn recorded_portions_keep_their_levels_and_a_later_one_has_the_confirmed_level() {
    let (s, _) = deliver(&installed(90, u128::MAX / 2), 1, 1_000, 11);
    let mut held = state(&s);
    let legacy = |level, amount| Work {
        level,
        amount,
        ..held.taps[0]
    };
    held.taps = vec![legacy(75, 400), legacy(80, 600)];
    let mut raw = vec![ROLE_BOOSTS];
    held.encode(&mut raw);

    let (after, work) = deliver(&raw, 2, 2_000, 12);
    let recorded = state(&after).taps;
    let levels = recorded.iter().map(|w| (w.level, w.amount));
    assert_eq!(
        levels.collect::<Vec<_>>(),
        [(75, 400), (80, 600), (90, 2_000)]
    );
    let paid = TapInput::from_body(&sent(&work, method::ROOT_GET_TAP)[0].body).unwrap();
    assert_eq!((paid.epoch, paid.level, paid.amount), (0, 90, 2_000));
}

mod case_rows;

#[test]
fn the_claim_names_the_mixed_epoch_or_the_single_code_of_all_its_portions() {
    for previous in [[7; 32], [8; 32]] {
        let (first, _) = deliver(&installed(0, 0), 1, 1, 10);
        let mut st = state(&first);
        st.taps_code = previous;
        let mut raw = vec![ROLE_BOOSTS];
        st.encode(&mut raw);
        let (second, _) = deliver(&raw, 1, 1, 20);
        let (_, out) = get_reward(&second, 3_000);
        let claims = requests(&out);
        assert_eq!(claims.len(), 1);
        let expected = if previous == [8; 32] {
            [8; 32]
        } else {
            [0xff; 32]
        };
        assert_eq!(claims[0].code, expected);
    }
}

#[test]
fn the_two_levels_up_to_the_last_certain_level_cost_exactly_their_sum() {
    let terms = initial_series(3).unwrap();
    let price = terms[22].0 + terms[23].0;
    for (level, count, funds, expected) in [
        (70, 0, price, status::MALFORMED),
        (69, 1, price, status::MALFORMED),
        (70, 3, price, status::MALFORMED),
        (70, 2, price - 1, status::NOT_COVERED),
        (70, 2, price, 0),
    ] {
        let start = installed(70, funds.into());
        let out = call(&start, buy_at(level, count, NOW, 1));
        assert_eq!(out.status_code, expected, "{level} {count} {funds}");
        if expected == 0 {
            let after = testing::state(&out);
            let current = state(&after);
            assert_eq!((current.level, current.balance), (72, 0));
            assert_eq!(
                refused(&after, buy_at(72, 2, NOW + 1, 2)),
                status::MALFORMED
            );
        } else {
            assert!(out.state_update.is_none());
            assert!(out.outbound_intents.is_empty());
        }
    }
}

#[test]
fn clipping_the_five_intervals_credits_only_the_new_seconds_through_now() {
    let c = 1_000;
    let now = 2_000;
    let mut raw = ok(
        &fresh(),
        from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(9, 0, 900, c),
            now,
        ),
    )
    .0;
    let mut balance = state(&raw).balance;
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let intervals = [
        (c - 50, c + 10, 10, c + 10),
        (c - 90, c - 20, 0, c + 10),
        (c + 30, c + 40, 10, c + 40),
        (c + 5, c + 35, 0, c + 40),
        (1_995, 2_100, 5, 2_000),
        (0, 0, 0, 2_000),
    ];
    #[cfg(feature = "provider-eligibility-prototype")]
    let intervals = [
        (c - 50, c + 10, 10, c + 10),
        (c - 90, c - 20, 0, c + 10),
        (c + 30, c + 40, 10, c + 40),
        (c + 5, c + 35, 0, c + 40),
        // Incomplete future coverage is denied, valid bounded report credits.
        (1_995, 2_100, 0, c + 40),
        (1_995, 2_000, 5, 2_000),
        (0, 0, 0, 2_000),
    ];
    for (start, end, extra, through) in intervals {
        let time = if end == 0 { now + 86_400 } else { now };
        let (after, out) = ok(
            &raw,
            from(
                wallet(),
                method::BOOSTS_COUNTS,
                earned_counts(9, 0, start, end),
                time,
            ),
        );
        assert_eq!(state(&after).credited_through, through);
        assert_eq!(state(&after).balance, balance + extra);
        assert_eq!(names(&out).contains(&event::CREDITED), extra > 0);
        balance += extra;
        raw = after;
    }
}

#[test]
fn the_wallet_and_root_have_disjoint_authority_over_valid_boosts_calls() {
    let source = installed(1, 200);
    let other = k1::wallet(&shared(), &[8; 32]);
    let counts = from(wallet(), method::BOOSTS_COUNTS, counts(1, 0), NOW);
    let paid = at(wallet(), method::BOOSTS_PAID, delivery_body(1, 5), 10, RICH);
    let reward = from(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), NOW);
    for mut c in [counts, paid, reward] {
        for who in [other, root(), a(9)] {
            c.from = Caller::Internal(avm(who));
            assert_eq!(refused(&source, c.clone()), status::UNAUTHORIZED);
        }
        c.from = Caller::Internal(avm(wallet()));
        assert_eq!(call(&source, c).status_code, 0);
    }
    for who in [wallet(), other, a(9)] {
        let mut c = reply(1000, 1, 5);
        c.from = Caller::Internal(avm(who));
        assert_eq!(refused(&source, c), status::UNAUTHORIZED);
    }
    assert_eq!(call(&source, reply(1000, 1, 5)).status_code, 0);
}

#[test]
fn the_root_gets_the_provider_hash_of_each_stream_even_if_the_other_reports_first() {
    let endpoints = [b"https://api.a.example/v1", b"https://api.b.example/v1"];
    for sequence in [[1, 2], [2, 1]] {
        let mut current = installed(0, PRICES[0] + PRICES[1]);
        for n in sequence {
            let provider = common::crypto::sha256(endpoints[n - 1]);
            let mut work = BoostsPaidArgs::from_body(&delivery_body(n as u64, 70)).unwrap();
            work.provider_id = provider;
            let (after, out) = ok(
                &current,
                at(wallet(), method::BOOSTS_PAID, work.to_body(), 2_100, RICH),
            );
            let taps = sent(&out, method::ROOT_GET_TAP);
            assert_eq!(taps.len(), 1);
            let tap = TapInput::from_body(&taps[0].body).unwrap();
            assert_eq!(taps[0].destination, avm(root()));
            assert_eq!((tap.provider, tap.amount), (provider, 70));
            current = after;
        }
    }
}

#[test]
fn the_selected_code_is_the_last_word_of_tap_reward_and_idle() {
    let source = installed(2, 0);
    let mut current = source;
    for seq in [2_100, 2_101] {
        let (after, out) = deliver(&current, 1, 1, seq);
        let work = sent(&out, method::ROOT_GET_TAP);
        assert_eq!(work.len(), 1);
        let tap = TapInput::from_body(&work[0].body).unwrap();
        assert_eq!(
            (tap.amount, tap.epoch, tap.level, tap.wallet_key),
            (1, 2_000, 2, KEY)
        );
        assert_eq!(&work[0].body[work[0].body.len() - 32..], &[8; 32]);
        current = after;
    }
    let (_, out) = get_reward(&current, 4_000);
    let claims = sent(&out, method::ROOT_TAP_REWARD);
    assert_eq!(claims.len(), 1);
    let body = &claims[0].body;
    assert_eq!(&body[body.len() - 32..], &[8; 32]);
    let request = TapReward::from_body(body).unwrap();
    assert_eq!(
        request
            .portions
            .iter()
            .map(|p| (p.amount, p.level))
            .collect::<Vec<_>>(),
        [(1, 2), (1, 2)]
    );
    let mut c = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 160),
        200,
    );
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
    c.balance = c.value.clone();
    let idle = call(&fresh(), c);
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        let request = sent(&idle, method::ROOT_IDLE);
        assert_eq!(request.len(), 1);
        let body = &request[0].body;
        assert_eq!(&body[body.len() - 32..], &[8; 32]);
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        assert!(sent(&idle, method::ROOT_IDLE).is_empty());
        assert_eq!(state(&testing::state(&idle)).balance, 60);
    }
}

#[test]
fn the_join_needs_no_sale_and_only_a_purchase_requests_a_callback() {
    let init = deploy_by(Caller::Internal(avm(wallet())));
    let raw = testing::state(&init);
    assert_eq!(state(&raw).wallet_key, Some(KEY));
    assert_eq!(state(&raw).locked, 0);
    assert_eq!(init.outbound_intents.len(), 1);
    assert!(init.callback_intents.is_empty());
    for sender in [KEY, wallet().account_id()] {
        let copy = deploy_with(Caller::External(sender), &k1::boosts_init(&shared()));
        assert_eq!(copy.status_code, 0);
        assert!(copy.outbound_intents.is_empty() && copy.callback_intents.is_empty());
    }
    let join = sent(&init, method::ROOT_INITIAL_JOIN)[0];
    assert_eq!(join.body, KEY.to_body());
    let (registered, out) = root_receive_effect(&fresh_root().to_bytes(), join, 1100);
    let rs = mining_root::State::from_bytes(&registered).unwrap();
    assert_eq!(rs.levels[0], 1);
    assert_eq!(rs.levels.iter().sum::<i64>(), 1);
    assert_eq!(out.outbound_intents.len(), 1);
    assert!(out.callback_intents.is_empty());
    let answer = sent(&out, method::BOOSTS_INITIAL_JOINED)[0];
    assert_eq!(answer.body, (2000u64, 0u8).to_body());
    let mut impostor = paying(
        Call::new(
            join.destination,
            Caller::Internal(avm(a(9))),
            join.method_id,
            join.body.clone(),
            NOW,
        ),
        &join.extra,
    );
    impostor.balance = impostor.value.clone();
    let rejected = testing::call::<mining_root::MiningRoot>(&registered, impostor);
    assert_eq!(rejected.status_code, status::UNAUTHORIZED);
    assert!(rejected.state_update.is_none() && rejected.outbound_intents.is_empty());
    let mut reply = at(root(), answer.method_id, answer.body.clone(), 1101, RICH);
    let mut other = reply.clone();
    other.from = Caller::Internal(avm(wallet()));
    assert_eq!(refused(&raw, other), status::UNAUTHORIZED);
    reply.method = method::ROOT_LEVEL_TRANSITION;
    reply.callback = Some(CallbackHeader {
        cause_address: avm(me()),
        cause_msg_hash: [1; 32],
        status_code: 0,
    });
    assert_eq!(refused(&raw, reply.clone()), status::UNAUTHORIZED);
    reply.method = answer.method_id;
    reply.callback = None;
    for seq in [2100, 3100, 4100] {
        let silent = call(
            &raw,
            at(wallet(), method::BOOSTS_COUNTS, counts(0, 0), seq, RICH),
        );
        assert_eq!(silent.status_code, 0);
        assert!(silent.outbound_intents.is_empty());
        assert_eq!(
            state(&testing::applied(&raw, &silent)).membership,
            state(&raw).membership
        );
    }
    reply.seq_no = 4101;
    let accepted = call(&raw, reply);
    assert_eq!(accepted.status_code, 0);
    assert!(accepted.outbound_intents.is_empty());
    let confirmed = testing::applied(&raw, &accepted);
    assert_eq!(membership_level(&confirmed, 2000), Some(0));
    let mut current = state(&confirmed);
    current.balance = 1_000_000;
    let mut funded = vec![ROLE_BOOSTS];
    current.encode(&mut funded);
    let purchase = call(&funded, buy_at(0, 1, NOW, 4101));
    assert_eq!(purchase.status_code, 0);
    assert_eq!(purchase.callback_intents.len(), 1);
    let change = sent(&purchase, method::ROOT_LEVEL_TRANSITION)[0];
    let (_, result) = root_receive_effect(&registered, change, 4102);
    assert_eq!(result.status_code, 0);
    let mut callback = at(
        root(),
        change.method_id,
        result.callback_result_body,
        4103,
        RICH,
    );
    callback.callback = Some(CallbackHeader {
        cause_address: avm(me()),
        cause_msg_hash: [2; 32],
        status_code: 0,
    });
    let pending = testing::applied(&funded, &purchase);
    let done = call(&pending, callback);
    assert_eq!(done.status_code, 0);
    assert_eq!(
        state(&testing::applied(&pending, &done)).root_level,
        Some(1)
    );
}

#[test]
fn successive_purchases_move_one_member_and_replay_never_moves_it_twice() {
    let mut raw = installed(0, 1_000_000);
    let mut r = fresh_root();
    r.levels[0] = 1;
    let mut counts = r.to_bytes();
    for (from, to, seq) in [(0, 2, 1100), (2, 3, 1110)] {
        let request = buy_at(from, to - from, NOW, seq);
        let out = call(&raw, request.clone());
        assert_eq!(out.status_code, 0);
        assert_eq!(out.outbound_intents.len(), 1);
        let effect = sent(&out, method::ROOT_LEVEL_TRANSITION)[0];
        let u = EpochLevelUpdate::from_body(&effect.body).unwrap().0;
        assert_eq!(
            (u.wallet_key, u.join, u.old_level, u.new_level, u.unlocked),
            (KEY, false, from, to, 0)
        );
        assert_eq!(effect.extra, common::shell(ROOT_FEE));
        let (next, accepted) = root_receive_effect(&counts, effect, seq + 1);
        counts = next;
        assert_eq!(accepted.status_code, 0);
        let rs = mining_root::State::from_bytes(&counts).unwrap();
        assert_eq!(rs.levels[to as usize], 1);
        assert_eq!(rs.levels.iter().sum::<i64>(), 1);
        raw = testing::applied(&raw, &out);
        let accepted = confirm_level(&raw, 2000, to, seq + 2, 0);
        assert_eq!(accepted.status_code, 0);
        raw = testing::applied(&raw, &accepted);
        assert_eq!(state(&raw).level, to);
        if to == 3 {
            assert_eq!(refused(&raw, request), status::MALFORMED);
        }
    }
}

#[test]
fn the_effective_epoch_changes_on_level_but_not_on_custody() {
    let mut st = state(&installed(2, 1_000_000));
    let membership = st.membership.as_mut().unwrap();
    membership.effective = Some(EffectiveLevel {
        epoch: 1000,
        level: 2,
    });
    membership.pending = Some(PendingLevel {
        initial_join: false,
        sent_epoch: 1000,
        level: 2,
        unlocked: 7,
        imported: 0,
    });
    let mut raw = vec![ROLE_BOOSTS];
    st.encode(&mut raw);
    let check = |bytes: &[u8], id, seq, expected| {
        let (next, output) = deliver(bytes, id, 100, seq);
        let effects = sent(&output, method::ROOT_GET_TAP);
        assert_eq!(effects.len(), 1);
        let tap = TapInput::from_body(&effects[0].body).unwrap();
        assert_eq!(
            (tap.epoch, tap.level, tap.amount),
            (epoch_of(seq.into()), expected, 100)
        );
        next
    };
    let first = check(&raw, 1, 1100, 2);
    let answer = confirm_level(&first, 2000, 2, 1101, 0);
    let saved = testing::applied(&first, &answer);
    assert_eq!(
        state(&saved).membership.unwrap().effective,
        st.membership.unwrap().effective
    );
    let draw = call(
        &saved,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1110, RICH),
    );
    let pending = testing::applied(&saved, &draw);
    assert_eq!(state(&pending).level, 0);
    let purchase = call(&pending, buy_generation(1, 0, 1, NOW, 1111));
    let pending = testing::applied(&pending, &purchase);
    assert_eq!(state(&pending).level, 1);
    let second = check(&pending, 2, 1120, 2);
    let reset = confirm_level(&second, 2000, 0, 1121, 0);
    assert_eq!(sent(&reset, method::ROOT_LEVEL_TRANSITION).len(), 1);
    let again = testing::applied(&second, &reset);
    let answer = confirm_level(&again, 2000, 1, 1122, 0);
    let confirmed = testing::applied(&again, &answer);
    assert_eq!(membership_level(&confirmed, 1000), Some(2));
    check(&confirmed, 3, 2000, 1);
}

#[test]
fn a_root_refusal_is_retried_on_funding_and_silence_never_replays_a_move() {
    let mut root_state = fresh_root();
    root_state.levels[0] = 1;
    let first = call(&installed(0, 1_000_000), buy_at(0, 1, NOW, 10));
    let waiting = testing::applied(&installed(0, 1_000_000), &first);
    assert_eq!(sent(&first, method::ROOT_LEVEL_TRANSITION).len(), 1);
    let failed = confirm_level(&waiting, 0, 0, 11, status::MALFORMED);
    assert!(failed.outbound_intents.is_empty());
    let waiting = testing::applied(&waiting, &failed);
    assert_eq!(state(&waiting).root_level, Some(0));
    let second = call(&waiting, buy_at(1, 1, NOW, 10012));
    let moves = sent(&second, method::ROOT_LEVEL_TRANSITION);
    assert_eq!(moves.len(), 1);
    let delta = EpochLevelUpdate::from_body(&moves[0].body).unwrap().0;
    assert_eq!((delta.old_level, delta.new_level), (0, 2));
    let (root_raw, result) = root_receive_effect(&root_state.to_bytes(), moves[0], 10013);
    assert_eq!(result.status_code, 0);
    let saved = mining_root::State::from_bytes(&root_raw).unwrap();
    assert_eq!((saved.levels[0], saved.levels[2]), (0, 1));
    let silent = testing::applied(&waiting, &second);
    let third = call(&silent, buy_at(2, 1, NOW, 20013));
    assert_eq!(third.status_code, 0);
    assert!(sent(&third, method::ROOT_LEVEL_TRANSITION).is_empty());
    let member = state(&testing::applied(&silent, &third));
    assert_eq!(
        (
            member.level,
            member.membership.unwrap().pending.unwrap().level
        ),
        (3, 2)
    );
}

#[test]
fn three_commercial_changes_leave_the_sale_epoch_at_level_two() {
    let mut raw = installed(2, 1_000_000);
    for (id, new_level) in [(1, 3), (2, 4), (3, 0)] {
        let seq = 1010 + id * 10;
        let action = if new_level == 0 {
            at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), seq, RICH)
        } else {
            buy_at(new_level - 1, 1, NOW, seq)
        };
        let out = call(&raw, action);
        assert_eq!(out.status_code, 0);
        raw = testing::applied(&raw, &out);
        assert_eq!(state(&raw).level, new_level);
        if new_level == 3 {
            let result = confirm_level(&raw, 2000, 3, seq + 1, 0);
            raw = testing::applied(&raw, &result);
        }
        let amount = u128::from(id) * 11;
        let (next, work) = deliver(&raw, id.into(), amount, seq + 2);
        let item = TapInput::from_body(&sent(&work, method::ROOT_GET_TAP)[0].body).unwrap();
        assert_eq!((item.level, item.amount, item.epoch), (2, amount, 1000));
        raw = next;
    }
    let reply = confirm_level(&raw, 2000, 4, 1090, 0);
    let pending = testing::applied(&raw, &reply);
    let reply = confirm_level(&pending, 2000, 0, 1091, 0);
    let next = testing::applied(&pending, &reply);
    let (_, work) = deliver(&next, 4, 44, 2000);
    let item = TapInput::from_body(&sent(&work, method::ROOT_GET_TAP)[0].body).unwrap();
    assert_eq!((item.level, item.amount, item.epoch), (0, 44, 2000));
}

#[test]
fn a_new_owner_purchase_is_visible_before_the_population_cut() {
    let mut root = fresh_root();
    root.levels[0] = 1;
    let initial = installed(0, 10000);
    let sale = call(&initial, buy_at(0, 1, NOW, 1010));
    let child = testing::applied(&initial, &sale);
    assert_eq!(
        (state(&child).balance, state(&child).level),
        (10000 - PRICES[0], 1)
    );
    let (moved, reply) = root_receive_effect(
        &root.to_bytes(),
        sent(&sale, method::ROOT_LEVEL_TRANSITION)[0],
        1011,
    );
    assert_eq!(reply.status_code, 0);
    assert_eq!(reply.callback_result_body, (2000u64, 1u8).to_body());
    let registered = mining_root::State::from_bytes(&moved).unwrap();
    let cut = registered
        .population
        .iter()
        .find(|p| p.epoch == 1000)
        .unwrap();
    assert_eq!((cut.levels[0], cut.levels[1]), (1, 0));
    let update = confirm_level(&child, 2000, 1, 1012, 0);
    let saved = testing::applied(&child, &update);
    let mut counts = moved;
    for (id, seq, level) in [(1, 1020, 0), (2, 2020, 1)] {
        let (_, work) = deliver(&saved, id, 100, seq);
        let effect = sent(&work, method::ROOT_GET_TAP)[0];
        let tap = TapInput::from_body(&effect.body).unwrap();
        assert_eq!(tap.level, level);
        counts = root_receive_effect(&counts, effect, seq + 1).0;
        let rs = mining_root::State::from_bytes(&counts).unwrap();
        let entry = rs.taps.iter().find(|e| e.epoch == tap.epoch).unwrap();
        let population = rs.population.iter().find(|e| e.epoch == tap.epoch).unwrap();
        assert_eq!(population.levels[level as usize], 1);
        assert_eq!(entry.taps[level as usize], 100);
        assert_eq!(
            entry.coefficients.as_slice(),
            mining_root::coefficients(&population.levels)
        );
    }
}

#[test]
fn work_while_waiting_for_a_record_has_no_reward_route() {
    let owner = super::migration_tests::waiting_child();
    let pending = testing::state(&owner);
    let bill = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 71),
        1001,
        RICH,
    );
    let out = call(&pending, bill);
    assert_eq!(out.status_code, 0);
    assert_eq!(testing::applied(&pending, &out), pending);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::DROPPED]);
    assert_eq!(
        testing::field(&out.event_intents[0], "reason"),
        Some(dropped::REWARD_NOT_READY.into())
    );
    let (saved, delta) = ok(
        &pending,
        at(wallet(), method::BOOSTS_COUNTS, counts(2, 1), 1002, RICH),
    );
    assert!(delta.outbound_intents.is_empty());
    let view = state(&saved);
    assert_eq!((view.offers, view.deals), (2, 1));
    assert!(view.taps.is_empty() && view.old_taps.is_empty());
    assert_eq!((view.locked, view.balance), (0, 0));
}

#[test]
fn a_full_epoch_and_an_unfunded_delivery_leave_both_sets_of_work_intact() {
    let (mut raw, _) = deliver(&fresh(), 1, 7, 8001);
    let mut start = 0;
    for id in 2..=1025 {
        let (saved, out) = deliver(&raw, id, 13, 9001);
        assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
        raw = saved;
        if id == 2 {
            start = raw.len();
        }
    }
    let full = state(&raw);
    assert_eq!(full.taps.len(), 1024);
    assert_eq!(full.old_taps.len(), 1);
    assert_eq!(full.old_taps[0].amount, 7);
    assert!(full.taps.iter().all(|w| w.amount == 13));
    assert_eq!(raw.len() - start, 1023 * 49);
    for (id, money, reason) in [(1026, RICH, 1), (1027, 0, 3)] {
        let source = if money == 0 { fresh() } else { raw.clone() };
        let (next, output) = ok(
            &source,
            at(
                wallet(),
                method::BOOSTS_PAID,
                delivery_body(id, 17),
                9010,
                money,
            ),
        );
        assert_eq!(names(&output), [event::DROPPED]);
        assert_eq!(
            testing::field(&output.event_intents[0], "reason"),
            Some(reason)
        );
        assert!(output.outbound_intents.is_empty());
        assert_eq!(state(&next).taps, state(&source).taps);
        assert_eq!(state(&next).old_taps, state(&source).old_taps);
    }
}

#[test]
fn a_level_zero_member_proves_the_work_code_and_provider_at_the_root() {
    let mut counts = fresh_root();
    counts.levels[0] = 1;
    let mut start = state(&fresh());
    start.membership.as_mut().unwrap().effective = Some(EffectiveLevel {
        epoch: 1000,
        level: 0,
    });
    let mut raw = vec![ROLE_BOOSTS];
    start.encode(&mut raw);
    let (_, early) = deliver(&raw, 1, 100, 999);
    assert!(sent(&early, method::ROOT_GET_TAP).is_empty());
    assert_eq!(
        testing::field(
            early
                .event_intents
                .iter()
                .find(|e| e.event_name == event::DROPPED)
                .unwrap(),
            "reason"
        ),
        Some(4)
    );
    let (_, paid) = deliver(&raw, 2, 100, 1000);
    let original = sent(&paid, method::ROOT_GET_TAP)[0];
    for reason in [2, 3, 0] {
        let mut effect = original.clone();
        let mut tap = TapInput::from_body(&effect.body).unwrap();
        assert_eq!(tap.level, 0);
        match reason {
            2 => tap.code = [0x29; 32],
            3 => tap.provider = [0x38; 32],
            _ => {}
        }
        effect.body = tap.to_body();
        let (saved, result) = root_receive_effect(&counts.to_bytes(), &effect, 1010);
        let root_state = mining_root::State::from_bytes(&saved).unwrap();
        if reason == 0 {
            assert_eq!(root_state.taps.last().unwrap().taps[0], 100);
        } else {
            assert!(root_state.taps.is_empty());
            assert!(result.outbound_intents.is_empty());
            assert!(result.event_intents.iter().any(|e| e.event_name
                == if reason == 2 {
                    "tee.mining_root.outdated"
                } else {
                    "tee.mining_root.ineligible"
                }));
        }
    }
}

#[test]
fn the_release_catalog_debits_the_published_price_at_every_boundary() {
    for (target, cost, odds) in [
        (1u8, 1000, 1_000_000_000),
        (72, 960_000, 1_000_000_000),
        (73, 141_680, 800_000_000),
        (74, 212_520, 786_956_522),
        (96, 17_001_600, 500_000_000),
    ] {
        let before = target - 1;
        let series = series_of(target);
        let mut terms = initial_series(series).unwrap();
        if series == 4 {
            for (i, term) in terms.iter_mut().enumerate() {
                let step = i as u32;
                term.1 =
                    800_000_000 - (300_000_000u64 * u64::from(step) + 11).div_euclid(23) as u32;
                term.2 = 72.max(71 + i as u8);
            }
        }
        let row = terms[usize::from(before % 24)];
        assert_eq!((row.0, row.1), (cost, odds));
        let mut c = buy_at(before, 1, NOW, 1);
        c.rand = attempt_rand(&c, 0, before, odds, true);
        let class = series_class(series);
        let output = with_reads(
            &installed(before, u128::from(cost) + 23),
            &c,
            &[(
                catalog(),
                class,
                vec![(class, pack_series(&terms).to_vec())],
            )],
        );
        assert_eq!(output.status_code, 0);
        let saved = state(&testing::state(&output));
        assert_eq!((saved.balance, saved.level), (23, target));
    }
}

#[test]
fn below_the_first_price_activity_never_registers_a_second_member() {
    let mut counts = fresh_root();
    counts.levels[0] = 1;
    let mut raw = installed(0, PRICES[0] - 1);
    for seq in 1..=2 {
        let refused = call(&raw, buy_at(0, 1, NOW, seq));
        assert_eq!(refused.status_code, status::NOT_COVERED);
        assert!(refused.state_update.is_none() && refused.outbound_intents.is_empty());
    }
    let (saved, notice) = signal(&raw, OFFER_ON, NOW, None);
    assert!(sent(&notice, method::ROOT_INITIAL_JOIN).is_empty());
    raw = saved;
    for n in 1..=3 {
        let (saved, sale) = deliver(&raw, n, 9, 100 + n as u32);
        for out in [&notice, &sale] {
            assert!(sent(out, method::ROOT_INITIAL_JOIN).is_empty());
            assert!(sent(out, method::ROOT_LEVEL_TRANSITION).is_empty());
        }
        let (updated, result) = root_receive_effect(
            &counts.to_bytes(),
            sent(&sale, method::ROOT_GET_TAP)[0],
            110 + n as u32,
        );
        assert_eq!(result.status_code, 0);
        counts = mining_root::State::from_bytes(&updated).unwrap();
        assert_eq!(counts.levels[0], 1);
        assert_eq!(counts.levels.iter().sum::<i64>(), 1);
        raw = saved;
    }
    assert_eq!(state(&raw).level, 0);
}

#[test]
fn each_accepted_portion_keeps_its_claim_level_across_a_two_level_move() {
    let mut raw = installed(0, 10000);
    let mut epochs = Vec::new();
    for (counter, block, amount, level) in [
        (1, 10, 7, 0),
        (2, 1010, 11, 0),
        (3, 1020, 13, 0),
        (4, 2010, 17, 2),
    ] {
        let (saved, out) = deliver(&raw, counter, amount, block);
        epochs.extend(requests(&out));
        let tap = TapInput::from_body(&sent(&out, method::ROOT_GET_TAP)[0].body).unwrap();
        assert_eq!((tap.amount, tap.level), (amount, level));
        raw = saved;
        if counter == 2 {
            let bought = call(&raw, buy_at(0, 2, NOW, 1011));
            let waiting = testing::applied(&raw, &bought);
            let confirmed = confirm_level(&waiting, 2000, 2, 1012, 0);
            raw = testing::applied(&waiting, &confirmed);
        }
    }
    for seq in [3010, 4010] {
        let (next, out) = get_reward(&raw, seq);
        epochs.extend(requests(&out));
        raw = next;
    }
    let actual: Vec<_> = epochs
        .iter()
        .map(|request| {
            (
                request.epoch,
                request
                    .portions
                    .iter()
                    .map(|w| (w.level, w.amount))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            (0, vec![(0, 7)]),
            (1000, vec![(0, 11), (0, 13)]),
            (2000, vec![(2, 17)])
        ]
    );
}

#[test]
fn fresh_state_has_no_commit_slot_and_refuses_the_old_layout() {
    let state = fresh();
    let mut reader = Reader::new(&state[1..]);
    reader.bytes(2 * 64 + 4 + 4 + 8 + 16 + 16 + 1 + 16).unwrap();
    let _: Option<[u8; 32]> = reader.get().unwrap();
    let _: Option<u8> = reader.get().unwrap();
    let mut old = state.clone();
    old.insert(1 + reader.position(), 0); // the removed Option<TryCommit>::None
    assert!(BoostsState::from_bytes(&old[1..]).is_err());
    assert!(BoostsState::from_bytes(&state[1..]).is_ok());
}

#[test]
fn export_paid_bound_fixture() {
    let path = std::env::var_os("PAID_BOUND_EXPORT");
    let mut vectors = String::new();
    for (name, reports, active, pend, seq, lt) in [
        ("ordinary-retained-paid", 8, 8, 4, 1010, 1),
        ("maximal-retained-paid", 2046, 18_701, 18_680, 1010, 2),
        (
            "maximal-retained-epoch-shift",
            2046,
            18_701,
            18_680,
            2010,
            3,
        ),
        ("maximal-retained-two-claims", 2046, 18_701, 18_680, 3010, 4),
    ] {
        let mut st = large_level_callback_state(reports, active, pend, false);
        if st.taps.len() == MAX_EPOCH_PORTIONS {
            let work = st.taps.pop().unwrap();
            st.old_taps.push(work);
        }
        assert!(st.taps.len() < MAX_EPOCH_PORTIONS);
        assert!(st.old_taps.len() <= MAX_EPOCH_PORTIONS);
        st.epoch_start = 1000;
        st.epoch_start_old = 0;
        if seq > 1010 {
            // A confirmed membership may accrue in later epochs. The
            // original pending-cut fixture deliberately cannot.
            st.level = 89;
            let m = st.membership.as_mut().unwrap();
            m.pending = None;
            m.unlocked = 0;
            m.imported = 0;
        }
        let old = callback_state_raw(&st);
        assert!(old.len() + 49 <= common::MAX_STATE_BYTES);
        let mut c = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 7),
            seq,
            3 * tee_market_api::ROOT_CLAIM_FUNDING + tee_market_api::ROOT_GET_TAP_ROUTE + ROOT_FEE,
        );
        c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_PAID_ATTACHMENT)];
        c.mode = if old.len() < 65_536 {
            StateOutputMode::FullReplace
        } else {
            StateOutputMode::DataPatchList
        };
        c.fuel = MINING_FUEL;
        c.created_lt = lt;
        let raw = paid_bound_raw_with_reads(
            &old,
            &c,
            &[(
                root(),
                tee_market_api::ROOT_REWARD_READY_CLASS,
                vec![(tee_market_api::ROOT_REWARD_READY_CLASS, Vec::new())],
            )],
        );
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1, "{name}");
        let after = match out.state_update.as_ref().unwrap() {
            StateUpdate::FullReplace(b) => b.clone(),
            StateUpdate::DataPatchList(p) => testing::apply(&old, p),
        };
        let mut full = raw.clone();
        full[252] = 0;
        let old_output = Boosts::process_message(decode_message_input(&full).unwrap());
        assert_eq!(old_output.status_code, 0);
        let full_state = testing::state(&old_output);
        assert_eq!(after, full_state, "canonical state bytes: {name}");
        let mut effects = out.clone();
        effects.state_update = old_output.state_update.clone();
        assert_eq!(
            encode_message_output(&effects).unwrap(),
            encode_message_output(&old_output).unwrap(),
            "all non-state effects: {name}"
        );
        let updated = state(&after);
        assert_eq!(updated.taps.last().unwrap().amount, 7);
        assert_eq!(updated.votes.len(), active);
        assert_eq!(updated.pending_votes.len(), pend);
        let encoded = encode_message_output(&out).unwrap();
        println!(
            "{name}: old={} new={} raw={} out={}",
            old.len(),
            after.len(),
            raw.len(),
            encoded.len()
        );
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        if path.is_some() {
            vectors+=&format!("{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"1032\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}\n",hex(&raw),hex(&encoded));
        }
    }
    if let Some(path) = path {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn paid_partial_preserves_native_vote_restorations_and_checks_region_bounds() {
    // All state is generated by ordinary fixture constructor and native
    // pending wire slots. Compare full decoder and patch-mode effects.
    let mut st = large_level_callback_state(8, 2, 4, false);
    st.epoch_start = 1000;
    st.pending_votes[0].record = st.votes[0];
    st.pending_votes[1].record = st.votes[0];
    st.pending_votes[2].record = st.pending_votes[3].record;
    let mut raw = callback_state_raw(&st);
    let (start, n) = pending_array(&raw).unwrap();
    assert_eq!(n, 4);
    for i in [0, 1, 2] {
        raw[start + i * PENDING_VOTE_BYTES + VoteRecord::BYTES] = 3;
    }
    raw[start + 3 * PENDING_VOTE_BYTES + VoteRecord::BYTES] = 2;
    let call_out = |s: &[u8], mode: StateOutputMode| {
        let mut c = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(1, 7),
            1010,
            RICH,
        );
        c.mode = mode;
        call(s, c)
    };
    let full = call_out(&raw, StateOutputMode::FullReplace);
    let partial = call_out(&raw, StateOutputMode::DataPatchList);
    let a = testing::applied(&raw, &full);
    let b = testing::applied(&raw, &partial);
    assert_eq!(state(&a), state(&b));
    assert_ne!(
        a, b,
        "native unchanged tombstones intentionally remain until a vote-dependent operation"
    );
    let mut effects = partial.clone();
    effects.state_update = full.state_update.clone();
    assert_eq!(
        encode_message_output(&effects).unwrap(),
        encode_message_output(&full).unwrap()
    );
    // Structural bounds remain checked even in the immutable-region path.
    // Test only locally generated incomplete state, not delivered messages.
    let mut broken = raw.clone();
    broken.truncate(start + VoteRecord::BYTES);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let out = call_out(&broken, mode);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    }
}

/// Convert a legacy *test fixture* aggregate into one authentic synthetic
/// minute. Production never infers minute bounds from legacy reports.
#[cfg(feature = "provider-eligibility-prototype")]
fn minute_paid_fixture(c: &Call) -> Option<(Call, [u8; 32])> {
    use tee_market_api::provider_minutes::{MinuteBuckets, MinuteTotals, PaidMinutes, PaidPacket};
    let packet = PaidPacket::<BoostsPaidArgs>::from_body(&c.body).ok()?;
    let PaidPacket::Legacy(report) = packet else {
        let PaidPacket::Minutes(minutes) = packet else {
            unreachable!()
        };
        return Some((c.clone(), minutes.report.provider_id));
    };
    let provider = report.provider_id;
    let mut buckets = MinuteBuckets::default();
    let start = u64::from(report.totals.epoch) * tee_market_api::MINING_EPOCH_S;
    // The preexisting fixture's service epoch23 starts at6900; receipt7000
    // covers the first full minute. No test creates a fictitious future slot.
    if u64::from(c.time) <= start {
        return None;
    }
    buckets
        .record(
            report.totals.epoch,
            start,
            MinuteTotals::from_epoch(&report.totals),
        )
        .ok()?;
    let mut c = c.clone();
    c.body = PaidMinutes::new(report, c.time, buckets).ok()?.to_body();
    Some((c, provider))
}

#[cfg(feature = "provider-eligibility-prototype")]
fn observed_admission(
    provider: [u8; 32],
    revision: u64,
    time: u32,
) -> tee_market_api::provider_admission::ObservedAdmission {
    use tee_market_api::provider_admission::{Admission, ObservedAdmission};
    ObservedAdmission {
        admission: Admission {
            provider,
            revision,
            admitted: revision % 2 == 1,
        },
        time,
    }
}
#[cfg(feature = "provider-eligibility-prototype")]
fn admission(revision: u64, time: u32) -> tee_market_api::provider_admission::ObservedAdmission {
    observed_admission(PROVIDER, revision, time)
}
#[cfg(feature = "provider-eligibility-prototype")]
fn complete_time_fixture(
    _c: &Call,
    provider: [u8; 32],
) -> (
    Address,
    tee_market_api::provider_admission::ObservedAdmission,
) {
    use tee_market_api::provider_admission::PROVIDER_ELIGIBILITY_PACKAGE;
    (
        k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &provider),
        observed_admission(provider, 1, 0),
    )
}
#[cfg(feature = "provider-eligibility-prototype")]
fn code_approval_fixture(from_time: u32) -> tee_market_api::provider_code_approval::Snapshot {
    use tee_market_api::provider_code_approval::{Approval, Snapshot};
    Snapshot {
        approvals: vec![Approval {
            code: [8; 32],
            from_epoch: 0,
            from_time,
        }],
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
fn raw_with_time_proof(
    state: &[u8],
    c: &Call,
    source: Address,
    proofs: &[tee_market_api::provider_admission::ObservedAdmission],
    include_ready: bool,
    approvals: Option<(
        Address,
        Vec<tee_market_api::provider_code_approval::Snapshot>,
    )>,
) -> Vec<u8> {
    use tee_market_api::provider_admission::{EVENT_CLASS, EVENT_NAME, FIELD_NAME};
    use tee_market_api::provider_code_approval as code;
    let mut reads = vec![(
        source,
        EVENT_CLASS,
        proofs
            .iter()
            .map(|p| {
                (
                    EVENT_NAME,
                    source,
                    p.time,
                    common::event_fields(&[(FIELD_NAME, EventValue::Data(p.admission.to_bytes()))]),
                )
            })
            .collect::<Vec<_>>(),
    )];
    if include_ready {
        reads.push((
            root(),
            tee_market_api::ROOT_REWARD_READY_CLASS,
            vec![(
                tee_market_api::event::ROOT_REWARD_READY,
                root(),
                c.time,
                common::event_fields(&[("configured", EventValue::U64(1))]),
            )],
        ));
    }
    if let Some((source, snapshots)) = approvals {
        reads.push((
            source,
            code::EVENT_CLASS,
            snapshots
                .iter()
                .map(|s| {
                    (
                        code::EVENT_NAME,
                        source,
                        c.time,
                        common::event_fields(&[("approvals", EventValue::Data(s.to_bytes()))]),
                    )
                })
                .collect(),
        ));
    }
    raw_with_native_reads(state, c, reads)
}

#[cfg(feature = "provider-eligibility-prototype")]
type RawNativeRead = (Address, u64, Vec<(&'static str, Address, u32, Vec<u8>)>);
#[cfg(feature = "provider-eligibility-prototype")]
fn raw_with_native_reads(state: &[u8], c: &Call, mut reads: Vec<RawNativeRead>) -> Vec<u8> {
    reads.sort_by_key(|(address, class, _)| (address.0, *class));
    let mut requests = vec![reads.len() as u8, 0, 0, 0];
    let mut replies = vec![reads.len() as u8, 0, 0, 0];
    for (index, (address, class, events)) in reads.iter().enumerate() {
        address.encode(&mut requests);
        class.encode(&mut requests);
        (index as u16).encode(&mut replies);
        (events.len() as u16).encode(&mut replies);
        for (i, (name, topic, time, fields)) in events.iter().enumerate() {
            replies.extend_from_slice(&[0x41; 32]);
            (100u64 + i as u64).encode(&mut replies);
            time.encode(&mut replies);
            (i as u32).encode(&mut replies);
            class.encode(&mut replies);
            (name.len() as u16).encode(&mut replies);
            1u16.encode(&mut replies);
            (fields.len() as u32).encode(&mut replies);
            replies.extend_from_slice(name.as_bytes());
            64u16.encode(&mut replies);
            topic.encode(&mut replies);
            replies.extend_from_slice(fields);
        }
    }
    let mut raw = testing::raw_input(state, c);
    let length_at = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
    let message_at = length_at + 4;
    let msg_len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
    raw[length_at..message_at].copy_from_slice(&(msg_len + requests.len() as u32).to_le_bytes());
    raw[message_at + 1] |= 8;
    let section_at = message_at + 176;
    raw.splice(section_at..section_at, requests);
    raw.truncate(raw.len() - 4);
    (replies.len() as u32).encode(&mut raw);
    raw.extend_from_slice(&replies);
    raw
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn idle_provider_read_exact_first_clip_and_insufficient_evidence() {
    use tee_market_api::{
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_code_approval::{Approval, Snapshot},
    };
    let authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    let initial = fresh();
    let mut c = from(
        wallet(),
        method::BOOSTS_COUNTS,
        earned_counts(1, 0, 100, 260),
        300,
    );
    c.fuel = MINING_FUEL;
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
    c.balance = c.value.clone();
    let proof = vec![admission(1, 110), admission(2, 160), admission(3, 200)];
    // Last five native transitions with earlier evidence discarded. The
    // requested beginning is unknown; do not jump to a later positive span.
    let partial = vec![
        admission(3, 140),
        admission(4, 160),
        admission(5, 200),
        admission(6, 270),
        admission(7, 280),
    ];
    let incomplete = vec![admission(1, 110), admission(3, 200)];
    let wrong_provider = vec![observed_admission([0x33; 32], 1, 110)];
    let wrong_source = Address::new(authority.dapp_id(), [0x51; 32]);
    let other_code = Snapshot {
        approvals: vec![Approval {
            code: [7; 32],
            from_epoch: 0,
            from_time: 0,
        }],
    };
    let mut vectors = String::new();
    for (name, source, proofs, approvals, expected) in [
        (
            "idle-exact-clip",
            authority,
            proof.clone(),
            Some((root(), vec![code_approval_fixture(120)])),
            40,
        ),
        (
            "idle-relisted-code",
            authority,
            proof.clone(),
            Some((root(), vec![code_approval_fixture(210)])),
            50,
        ),
        (
            "idle-partial-denied",
            authority,
            partial,
            Some((root(), vec![code_approval_fixture(120)])),
            0,
        ),
        (
            "idle-incomplete-denied",
            authority,
            incomplete,
            Some((root(), vec![code_approval_fixture(120)])),
            0,
        ),
        (
            "idle-empty-denied",
            authority,
            vec![],
            Some((root(), vec![code_approval_fixture(120)])),
            0,
        ),
        (
            "idle-wrong-provider",
            authority,
            wrong_provider,
            Some((root(), vec![code_approval_fixture(120)])),
            0,
        ),
        (
            "idle-wrong-source",
            wrong_source,
            proof.clone(),
            Some((root(), vec![code_approval_fixture(120)])),
            0,
        ),
        ("idle-no-code", authority, proof.clone(), None, 0),
        (
            "idle-other-code",
            authority,
            proof.clone(),
            Some((root(), vec![other_code])),
            0,
        ),
        (
            "idle-wrong-code-source",
            authority,
            proof.clone(),
            Some((wallet(), vec![code_approval_fixture(120)])),
            0,
        ),
    ] {
        let raw = raw_with_time_proof(&initial, &c, source, &proofs, false, approvals);
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        assert!(sent(&out, method::ROOT_IDLE).is_empty(), "{name}");
        let next = state(&testing::applied(&initial, &out));
        assert_eq!((next.offers, next.deals), (1, 0), "{name}");
        assert_eq!(next.balance, expected, "{name}");
        assert_eq!(
            names(&out).contains(&event::CREDITED),
            expected > 0,
            "{name}"
        );
        append_provider_vector(&mut vectors, name, &raw, &out, 2_000_000);
    }
    // A real first admission from a month ago never expires. No-op
    // governance has no ring record; a duplicate transition is invalid.
    for (name, history, expected) in [
        ("idle-stable-month-old", vec![admission(1, 0)], 160),
        (
            "idle-duplicate-transition-denied",
            vec![admission(1, 0), admission(1, 0)],
            0,
        ),
        (
            "idle-future-transition-denied",
            vec![admission(1, 2_592_301)],
            0,
        ),
        (
            "idle-latest-removal-denied",
            vec![admission(1, 0), admission(2, 50)],
            0,
        ),
    ] {
        let mut later = c.clone();
        later.time = 2_592_300;
        let raw = raw_with_time_proof(
            &initial,
            &later,
            authority,
            &history,
            false,
            Some((root(), vec![code_approval_fixture(0)])),
        );
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        assert_eq!(
            state(&testing::applied(&initial, &out)).balance,
            expected,
            "{name}"
        );
        assert!(sent(&out, method::ROOT_IDLE).is_empty());
        append_provider_vector(&mut vectors, name, &raw, &out, 2_000_000);
    }
    // Old Root chooses first clip120–160; watermark already180 makes it
    // zero credit. Do not select later200–260 in the new local path.
    let mut held = state(&initial);
    held.balance = 60;
    held.credited_through = 180;
    let held = callback_state_raw(&held);
    let raw = raw_with_time_proof(
        &held,
        &c,
        authority,
        &proof,
        false,
        Some((root(), vec![code_approval_fixture(120)])),
    );
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(state(&testing::applied(&held, &out)).balance, 60);
    assert!(!names(&out).contains(&event::CREDITED));
    append_provider_vector(
        &mut vectors,
        "idle-first-clip-below-watermark",
        &raw,
        &out,
        2_000_000,
    );
    let raw = testing::raw_input(&initial, &c);
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    assert_eq!(state(&testing::applied(&initial, &out)).offers, 1);
    assert_eq!(state(&testing::applied(&initial, &out)).balance, 0);
    append_provider_vector(&mut vectors, "idle-no-read", &raw, &out, 2_000_000);
    if let Some(path) = std::env::var_os("BOOSTS_IDLE_PROVIDER_GATE_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
fn append_provider_vector(
    vectors: &mut String,
    name: &str,
    raw: &[u8],
    out: &MessageOutput,
    budget: u64,
) {
    if std::env::var_os("BOOSTS_PROVIDER_GATE_VECTORS").is_some()
        || std::env::var_os("BOOSTS_IDLE_PROVIDER_GATE_VECTORS").is_some()
    {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let encoded = encode_message_output(out).unwrap();
        *vectors += &format!(
            r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true}}"#,
            hex(raw),
            hex(&encoded)
        );
        vectors.push('\n');
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
fn provider_drops(out: &MessageOutput) -> Vec<(u64, u128, u64)> {
    out.event_intents
        .iter()
        .filter(|e| e.event_name == event::DROPPED)
        .map(|e| {
            (
                testing::field(e, "reason").unwrap() as u64,
                testing::field(e, "amount").unwrap(),
                testing::field(e, "portions").unwrap() as u64,
            )
        })
        .collect()
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn paid_partial_diagnostics_with_two_claims_at_native_state_bound() {
    // Same legitimate near-4MiB fixture as export_paid_bound_fixture:
    // existing voting region is retained, old epochs close normally.
    use tee_market_api::{
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_minutes::{MinuteBuckets, MinuteTotals, PaidMinutes},
    };
    let mut st = large_level_callback_state(2046, 18_701, 18_680, false);
    if st.taps.len() == MAX_EPOCH_PORTIONS {
        let work = st.taps.pop().unwrap();
        st.old_taps.push(work);
    }
    st.epoch_start = 1000;
    st.epoch_start_old = 0;
    st.level = 89;
    let membership = st.membership.as_mut().unwrap();
    membership.pending = None;
    membership.unlocked = 0;
    membership.imported = 0;
    let state_bytes = callback_state_raw(&st);
    assert!(state_bytes.len() > common::MAX_STATE_BYTES - 1024);
    assert!(state_bytes.len() + 49 <= common::MAX_STATE_BYTES);
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 7),
        3010,
        3 * tee_market_api::ROOT_CLAIM_FUNDING + tee_market_api::ROOT_GET_TAP_ROUTE + ROOT_FEE,
    );
    c.time = 7201;
    c.fuel = tee_market_api::BOOSTS_PAID_FUEL;
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_PAID_ATTACHMENT)];
    c.mode = StateOutputMode::DataPatchList;
    let mut report = BoostsPaidArgs::from_body(&c.body).unwrap();
    let buckets = MinuteBuckets(core::array::from_fn(|i| MinuteTotals {
        amount: 1u128 << i,
        paid_n: 1,
        input: i as u64 + 1,
        ..MinuteTotals::default()
    }));
    report.totals = buckets.total().unwrap().to_epoch(23);
    c.body = PaidMinutes::new(report, 7200, buckets).unwrap().to_body();
    let authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    let proofs = [
        admission(2, 6930),
        admission(3, 6930),
        admission(4, 6990),
        admission(5, 7020),
        admission(6, 7080),
    ];
    let raw = raw_with_time_proof(&state_bytes, &c, authority, &proofs, true, None);
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    assert_eq!(sent(&out, method::ROOT_TAP_REWARD).len(), 2);
    let taps = sent(&out, method::ROOT_GET_TAP);
    assert_eq!(taps.len(), 1);
    assert_eq!(TapInput::from_body(&taps[0].body).unwrap().amount, 4);
    assert_eq!(
        provider_drops(&out),
        vec![
            (dropped::PROVIDER_NOT_ADMITTED, 26, 3),
            (dropped::PROVIDER_HISTORY_UNKNOWN, 1, 1),
        ]
    );
    let after = testing::applied(&state_bytes, &out);
    let updated = state(&after);
    assert_eq!(updated.taps.last().unwrap().amount, 4);
    assert_eq!(updated.votes.len(), 18_701);
    assert_eq!(updated.pending_votes.len(), 18_680);
    // Compare all state bytes/effects with the full native decoder.
    let mut full = raw.clone();
    full[252] = 0;
    let full_out = Boosts::process_message(decode_message_input(&full).unwrap());
    assert_eq!(full_out.status_code, 0);
    assert_eq!(after, testing::state(&full_out));
    let mut effects = out.clone();
    effects.state_update = full_out.state_update.clone();
    assert_eq!(
        encode_message_output(&effects).unwrap(),
        encode_message_output(&full_out).unwrap()
    );
    let encoded = encode_message_output(&out).unwrap();
    println!(
        "max paid partial: old={} new={} raw={} out={}",
        state_bytes.len(),
        after.len(),
        raw.len(),
        encoded.len()
    );
    if let Some(path) = std::env::var_os("BOOSTS_MAX_PROVIDER_GATE_VECTOR") {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let row = format!(
            r#"{{"name":"paid-max-state-partial-two-claims","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":16000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"16","route":"paid","remainder":"burn"}}}}"#,
            hex(&raw),
            hex(&encoded)
        );
        std::fs::write(path, row + "\n").unwrap();
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn paid_minute_provider_read_selects_one_exact_row_and_event() {
    use tee_market_api::{
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_minutes::{MinuteBuckets, MinuteTotals, PaidMinutes},
    };
    let authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    let initial = installed(2, 0);
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 7),
        1100,
        RICH,
    );
    c.time = 7201;
    c.fuel = tee_market_api::BOOSTS_PAID_FUEL;
    let mut report = BoostsPaidArgs::from_body(&c.body).unwrap();
    let minutes = MinuteBuckets(core::array::from_fn(|i| MinuteTotals {
        input: 10 * (i as u64 + 1),
        cached: i as u64,
        output: 2,
        amount: i as u128 + 1,
        commission: 2,
        paid_n: 1,
        refused_n: i as u32,
    }));
    report.totals = minutes.total().unwrap().to_epoch(23);
    let packet = PaidMinutes::new(report.clone(), 7200, minutes).unwrap();
    c.body = packet.to_body();
    let full = vec![admission(1, 0)];
    // Earliest retained ordinal2 is a removal at6930, so earlier
    // history is unknown. Same-time readmission is a distinct transition.
    // Only slot2 [7020,7080) lies in one admitted window.
    let one = vec![
        admission(2, 6930),
        admission(3, 6930),
        admission(4, 6990),
        admission(5, 7020),
        admission(6, 7080),
    ];
    let none = vec![admission(1, 0), admission(2, 6900)];
    // Retained native five-event suffix starts at7140. Only slot4 is
    // known and admitted; no extrapolation into discarded history.
    let partial = vec![
        admission(3, 7140),
        admission(4, 7140),
        admission(5, 7140),
        admission(6, 7140),
        admission(7, 7140),
    ];
    let unknown = vec![admission(1, 0), admission(3, 7140)];
    let wrong = vec![observed_admission([0x33; 32], 1, 0)];
    let other_source = Address::new(authority.dapp_id(), [0x51; 32]);
    let mut vectors = String::new();
    for (name, source, proofs, mask) in [
        ("paid-five-minutes", authority, full.clone(), 31u8),
        (
            "paid-duplicate-transition-denied",
            authority,
            vec![admission(1, 0), admission(1, 0)],
            0,
        ),
        ("paid-one-minute-crossing-denied", authority, one, 4),
        ("paid-zero-minutes", authority, none, 0),
        ("paid-partial-coverage", authority, partial, 16),
        ("paid-unknown-newest", authority, unknown, 0),
        ("paid-wrong-provider", authority, wrong, 0),
        ("paid-wrong-source", other_source, full.clone(), 0),
        ("paid-read-empty", authority, vec![], 0),
    ] {
        let raw = raw_with_time_proof(&initial, &c, source, &proofs, true, None);
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        let next = state(&testing::applied(&initial, &out));
        let totals = minutes
            .0
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .fold(MinuteTotals::default(), |a, (_, b)| {
                a.checked_add(*b).unwrap()
            })
            .to_epoch(23);
        let taps = sent(&out, method::ROOT_GET_TAP);
        let events = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::PAID)
            .collect::<Vec<_>>();
        if totals.amount == 0 {
            assert!(
                taps.is_empty() && events.is_empty() && next.taps.is_empty(),
                "{name}"
            );
        } else {
            assert_eq!(taps.len(), 1, "{name}");
            assert_eq!(next.taps.len(), 1, "{name}");
            let tap = TapInput::from_body(&taps[0].body).unwrap();
            assert_eq!(
                (tap.epoch, tap.level, tap.amount, tap.provider),
                (1000, 2, totals.amount, PROVIDER),
                "{name}"
            );
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].fields_binary,
                common::event_fields(&[
                    ("amount", EventValue::U128(totals.amount)),
                    ("cached", EventValue::U64(totals.cached)),
                    ("commission", EventValue::U128(totals.commission)),
                    (
                        "free_shell",
                        EventValue::U128(
                            RICH - tee_market_api::ROOT_GET_TAP_ROUTE
                                - ROOT_FEE
                                - tee_market_api::root_claim_funding(1, 1)
                        )
                    ),
                    ("input", EventValue::U64(totals.input)),
                    ("mining_epoch", EventValue::U64(totals.epoch.into())),
                    ("model_hash", EventValue::Data(report.model_hash.to_vec())),
                    ("output", EventValue::U64(totals.output)),
                    ("paid_n", EventValue::U64(totals.paid_n.into())),
                    ("refused_n", EventValue::U64(totals.refused_n.into())),
                    ("stream", EventValue::Address(avm(report.stream))),
                ])
            );
        }
        let expected_drops = match name {
            "paid-five-minutes" => vec![],
            "paid-one-minute-crossing-denied" => vec![
                (dropped::PROVIDER_NOT_ADMITTED, 11, 3),
                (dropped::PROVIDER_HISTORY_UNKNOWN, 1, 1),
            ],
            "paid-zero-minutes" => vec![(dropped::PROVIDER_NOT_ADMITTED, 15, 5)],
            "paid-partial-coverage" => vec![(dropped::PROVIDER_HISTORY_UNKNOWN, 10, 4)],
            _ => vec![(dropped::PROVIDER_HISTORY_UNKNOWN, 15, 5)],
        };
        assert_eq!(provider_drops(&out), expected_drops, "{name}");
        assert_eq!(
            provider_drops(&out).iter().map(|(_, a, _)| a).sum::<u128>() + totals.amount,
            report.totals.amount,
            "{name}"
        );
        append_provider_vector(&mut vectors, name, &raw, &out, 16_000_000);
    }
    for (name, now, history, expected) in [
        ("paid-stable-month-old", 2_600_000, full.clone(), 15),
        (
            "paid-future-transition-denied",
            7201,
            vec![admission(1, 7202)],
            0,
        ),
        (
            "paid-same-time-transition-crossing",
            7201,
            vec![admission(1, 0), admission(2, 6930), admission(3, 6930)],
            14,
        ),
    ] {
        let mut later = c.clone();
        later.time = now;
        let raw = raw_with_time_proof(&initial, &later, authority, &history, true, None);
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        let taps = sent(&out, method::ROOT_GET_TAP);
        if expected == 0 {
            assert!(taps.is_empty(), "{name}");
        } else {
            assert_eq!(taps.len(), 1, "{name}");
            assert_eq!(
                TapInput::from_body(&taps[0].body).unwrap().amount,
                expected,
                "{name}"
            );
        }
        let drops = match name {
            "paid-future-transition-denied" => vec![(dropped::PROVIDER_HISTORY_UNKNOWN, 15, 5)],
            "paid-same-time-transition-crossing" => vec![(dropped::PROVIDER_NOT_ADMITTED, 1, 1)],
            _ => vec![],
        };
        assert_eq!(provider_drops(&out), drops, "{name}");
        append_provider_vector(&mut vectors, name, &raw, &out, 16_000_000);
    }
    // Legacy report with exact provider proof lacks original minute bounds.
    let legacy = Call {
        body: report.to_body(),
        ..c.clone()
    };
    let raw = raw_with_time_proof(&initial, &legacy, authority, &full, true, None);
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    assert!(sent(&out, method::ROOT_GET_TAP).is_empty());
    assert_eq!(
        provider_drops(&out),
        vec![(dropped::LEGACY_PAID_BOUNDS, 15, 1)]
    );
    append_provider_vector(
        &mut vectors,
        "paid-legacy-no-bounds",
        &raw,
        &out,
        16_000_000,
    );
    // Nonzero terminal partial minute ends at actual flush time, not future.
    let mut terminal = minutes;
    terminal.0[3] = MinuteTotals::default();
    terminal.0[4] = MinuteTotals::default();
    let mut terminal_report = report.clone();
    terminal_report.totals = terminal.total().unwrap().to_epoch(23);
    let terminal_packet = PaidMinutes::new(terminal_report.clone(), 7030, terminal).unwrap();
    let terminal_proof = vec![admission(1, 0), admission(2, 7030)];
    let terminal_call = Call {
        body: terminal_packet.to_body(),
        ..c.clone()
    };
    let raw = raw_with_time_proof(
        &initial,
        &terminal_call,
        authority,
        &terminal_proof,
        true,
        None,
    );
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(
        TapInput::from_body(&sent(&out, method::ROOT_GET_TAP)[0].body)
            .unwrap()
            .amount,
        6
    );
    append_provider_vector(
        &mut vectors,
        "paid-terminal-partial",
        &raw,
        &out,
        16_000_000,
    );
    // Terminal coverage includes the settlement second, not one future
    // second; a real remove at precisely now still ends the original window.
    for (name, now, through, proof, amount, drops, funded) in [
        (
            "paid-current-second",
            7030,
            7031,
            full.clone(),
            6,
            vec![],
            true,
        ),
        (
            "paid-current-second-removal",
            7030,
            7031,
            vec![admission(1, 0), admission(2, 7030)],
            3,
            vec![(dropped::PROVIDER_NOT_ADMITTED, 3, 1)],
            true,
        ),
        (
            "paid-current-second-future-event",
            7030,
            7031,
            vec![admission(1, 7031)],
            0,
            vec![(dropped::PROVIDER_HISTORY_UNKNOWN, 6, 3)],
            true,
        ),
        (
            "paid-current-second-future-coverage",
            7030,
            7032,
            full.clone(),
            0,
            vec![(dropped::FUTURE_PAID_BOUNDS, 6, 3)],
            true,
        ),
        (
            "paid-current-second-new-admission",
            7020,
            7021,
            vec![admission(1, 7020)],
            3,
            vec![(dropped::PROVIDER_NOT_ADMITTED, 3, 2)],
            true,
        ),
        (
            "paid-current-second-unfunded-accepted-part",
            7030,
            7031,
            vec![admission(1, 0), admission(2, 7030)],
            0,
            vec![
                (dropped::PROVIDER_NOT_ADMITTED, 3, 1),
                (dropped::NO_ROUTE, 3, 1),
            ],
            false,
        ),
    ] {
        let mut current = c.clone();
        current.time = now;
        current.body = PaidMinutes::new(terminal_report.clone(), through, terminal)
            .unwrap()
            .to_body();
        if !funded {
            current.balance.clear();
        }
        let raw = raw_with_time_proof(&initial, &current, authority, &proof, true, None);
        let out = Boosts::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        let taps = sent(&out, method::ROOT_GET_TAP);
        let next = state(&testing::applied(&initial, &out));
        if amount == 0 {
            assert!(taps.is_empty() && next.taps.is_empty(), "{name}");
        } else {
            assert_eq!(taps.len(), 1, "{name}");
            assert_eq!(next.taps.len(), 1, "{name}");
            assert_eq!(
                TapInput::from_body(&taps[0].body).unwrap().amount,
                amount,
                "{name}"
            );
        }
        assert_eq!(provider_drops(&out), drops, "{name}");
        assert_eq!(
            provider_drops(&out).iter().map(|(_, a, _)| a).sum::<u128>() + amount,
            6
        );
        append_provider_vector(&mut vectors, name, &raw, &out, 16_000_000);
    }

    // No suitable future time may be inferred by changing flush timestamp.
    let future = PaidMinutes::new(report, 7300, minutes).unwrap();
    let future_call = Call {
        body: future.to_body(),
        ..c
    };
    let raw = raw_with_time_proof(&initial, &future_call, authority, &full, true, None);
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    assert!(sent(&out, method::ROOT_GET_TAP).is_empty());
    assert_eq!(
        provider_drops(&out),
        vec![(dropped::FUTURE_PAID_BOUNDS, 15, 5)]
    );
    append_provider_vector(
        &mut vectors,
        "paid-future-flush-denied",
        &raw,
        &out,
        16_000_000,
    );
    if let Some(path) = std::env::var_os("BOOSTS_PROVIDER_GATE_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

/// The same chronological idle report cannot advance the global watermark
/// twice, including after a later provider transition or a different provider.
#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn idle_watermark_is_monotonic_across_replays_and_providers() {
    use tee_market_api::{provider_admission::PROVIDER_ELIGIBILITY_PACKAGE, BoostsCounts};
    let mut raw = fresh();
    let authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    let other = [0x73; 32];
    let other_authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &other);
    let ring = vec![admission(1, 110), admission(2, 160), admission(3, 200)];
    let other_ring = vec![observed_admission(other, 1, 10)];
    let mut vectors = String::new();
    // One first clip, replay, later report earning the second window,
    // overlapping another provider, then one misfunded fresh interval.
    for (name, provider, source, proof, from_, to, now, offers, funding, expected, watermark) in [
        (
            "idle-seq-first",
            PROVIDER,
            authority,
            ring.clone(),
            100,
            260,
            300,
            1,
            true,
            40,
            160,
        ),
        (
            "idle-seq-repeat",
            PROVIDER,
            authority,
            ring.clone(),
            100,
            260,
            301,
            2,
            true,
            40,
            160,
        ),
        (
            "idle-seq-second-window",
            PROVIDER,
            authority,
            ring.clone(),
            160,
            260,
            302,
            3,
            true,
            100,
            260,
        ),
        (
            "idle-seq-overlap-provider",
            other,
            other_authority,
            other_ring.clone(),
            240,
            300,
            303,
            4,
            true,
            140,
            300,
        ),
        (
            "idle-seq-no-attachment",
            other,
            other_authority,
            other_ring.clone(),
            300,
            320,
            322,
            5,
            false,
            160,
            320,
        ),
        (
            "idle-seq-repeat-no-attachment",
            other,
            other_authority,
            other_ring.clone(),
            300,
            320,
            323,
            6,
            true,
            160,
            320,
        ),
        (
            "idle-seq-month-later",
            other,
            other_authority,
            other_ring,
            320,
            350,
            2_592_350,
            7,
            true,
            190,
            350,
        ),
    ] {
        let mut counts = BoostsCounts::from_body(&earned_counts(offers, 0, from_, to)).unwrap();
        counts.endpoint = provider;
        let mut c = from(wallet(), method::BOOSTS_COUNTS, counts.to_body(), now);
        c.seq_no = if now > 1_000_000 { 100_000 } else { offers };
        c.fuel = MINING_FUEL;
        // The optional former attachment may still arrive as native balance;
        // a fresh provider-verified interval needs none of it.
        if funding {
            c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
        }
        c.balance = c.value.clone();
        let input = raw_with_time_proof(
            &raw,
            &c,
            source,
            &proof,
            false,
            Some((root(), vec![code_approval_fixture(120)])),
        );
        let out = Boosts::process_message(decode_message_input(&input).unwrap());
        assert_eq!(out.status_code, 0, "{name}");
        assert!(sent(&out, method::ROOT_IDLE).is_empty());
        let previous = state(&raw).balance;
        raw = testing::applied(&raw, &out);
        let next = state(&raw);
        assert_eq!(
            (next.balance, next.credited_through, next.offers),
            (expected, watermark, offers),
            "{name}"
        );
        let credited: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == event::CREDITED)
            .collect();
        if expected > previous {
            assert_eq!(credited.len(), 1);
            assert_eq!(
                testing::field(credited[0], "seconds"),
                Some(expected - previous)
            );
        } else {
            assert!(credited.is_empty());
        }
        append_provider_vector(&mut vectors, name, &input, &out, 2_000_000);
    }
    if let Some(path) = std::env::var_os("BOOSTS_IDLE_PROVIDER_GATE_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

/// Two eligible minute buckets belong to one previously existing paid work
/// portion. Exercise the actual Boosts roll and the Root's native mint, with
/// a real denominator where splitting would lose one unit by rounding.
#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn selected_minutes_reach_root_as_one_original_floor_and_one_claim() {
    selected_minutes_floor_and_claim(false);
}

/// Same actual paid/claim sequence on a native-initialized PJ02 Root, with
/// the selected feature Boosts build approved by a normal multisig call.
/// Empty legacy provider records must not veto an already verified report.
#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn selected_minutes_reach_fresh_tagged_root_without_legacy_provider_gate() {
    selected_minutes_floor_and_claim(true);
}

#[cfg(feature = "provider-eligibility-prototype")]
fn selected_minutes_floor_and_claim(tagged: bool) {
    use avm_contract_sdk::{encode_mint_output, MintContract};
    use mining_root::MiningRoot;
    use tee_market_api::{
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_minutes::{MinuteBuckets, MinuteTotals, PaidMinutes},
        FEE_UNIT,
    };
    // Exact published selected feature Boosts identity, not the legacy
    // helper's synthetic selected id. The Root constructor verifies the
    // corresponding package and automatically creates PJ02.
    let pinned = wallet::boosts_code();
    let mut ids = shared().ids;
    if tagged {
        ids.packages.boosts = pinned.package_id;
    }
    let network = k1::shared(&shared().gosh, &ids);
    let root_address = k1::mining_root(&network);
    let wallet_address = k1::wallet(&network, &KEY);
    let boosts_address = k1::boosts(&network, &wallet_address);
    let selected = if tagged {
        pinned.selected_code_id
    } else {
        [8; 32]
    };
    let export = tagged
        .then(|| std::env::var_os("TEE_TAGGED_ROUNDING_VECTORS"))
        .flatten();
    let emit = |contract: &str, name: &str, raw: &[u8], output: &[u8], funding: u128| {
        if let Some(dir) = &export {
            use std::io::Write;
            let file = std::path::Path::new(dir).join(format!("{contract}.jsonl"));
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            let budget = funding * 1_000_000;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(file)
                .unwrap();
            writeln!(
                f,
                r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"{funding}","route":"paid","remainder":"burn"}}}}"#,
                hex(raw), hex(output),
            ).unwrap();
        }
    };
    let mut initial = state(&installed(2, 0));
    initial.wallet = wallet_address;
    initial.mining_root = root_address;
    initial.catalog = k1::mamaboard_catalog(&network);
    let start = [vec![ROLE_BOOSTS], initial.to_bytes()].concat();
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 5),
        1100,
        RICH,
    );
    c.to = avm(boosts_address);
    c.from = Caller::Internal(avm(wallet_address));
    c.time = 7201;
    c.fuel = tee_market_api::BOOSTS_PAID_FUEL;
    let mut report = BoostsPaidArgs::from_body(&c.body).unwrap();
    let minutes = MinuteBuckets(
        [MinuteTotals {
            amount: 1,
            paid_n: 1,
            input: 1,
            ..MinuteTotals::default()
        }; 5],
    );
    report.totals = minutes.total().unwrap().to_epoch(23);
    c.body = PaidMinutes::new(report, 7200, minutes).unwrap().to_body();
    let authority =
        k1::provider_eligibility(&root_address, &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    // First two full minutes admitted, the last three after removal denied.
    let mut footer = Vec::new();
    let mut ready_fields = common::event_fields(&[("configured", EventValue::U64(1))]);
    let mut root_state = if tagged {
        let admin = Caller::Internal(avm(k1::multisig(&network)));
        let init = testing::init::<MiningRoot>(Call::new(
            avm(root_address),
            admin,
            0,
            envelope(
                network.ids.packages.mining_root,
                network.gosh,
                k1::MINING_ROOT_SALT,
                &k1::shared_init(&network),
            ),
            6700,
        ));
        assert_eq!(init.status_code, 0);
        let mut raw = testing::state(&init);
        assert_eq!(&raw[raw.len() - 30..raw.len() - 26], b"PJ02");
        footer = raw[raw.len() - 30..].to_vec();
        assert_eq!(&footer[4..], &[0; 26]);
        let mut reward = tee_market_api::RewardConfig::genesis(NOW);
        reward.reward_adjustment = 1;
        reward.calc_reward_num = 1;
        reward.reward_last_time = 7201;
        let config = testing::call::<MiningRoot>(
            &raw,
            Call::new(
                avm(root_address),
                admin,
                method::ROOT_SET_PARAMS,
                reward.to_body(),
                6700,
            ),
        );
        assert_eq!(config.status_code, 0);
        let ready = config
            .event_intents
            .iter()
            .find(|e| e.event_class == tee_market_api::ROOT_REWARD_READY_CLASS)
            .unwrap();
        assert_eq!(ready.topics, vec![root_address.0.to_vec()]);
        ready_fields = ready.fields_binary.clone();
        raw = testing::applied(&raw, &config);
        let approval = testing::call::<MiningRoot>(
            &raw,
            Call::new(
                avm(root_address),
                admin,
                method::ROOT_SET_BOOSTS_CODES,
                vec![selected].to_body(),
                6700,
            ),
        );
        assert_eq!(approval.status_code, 0);
        assert!(approval
            .event_intents
            .iter()
            .any(|e| { e.event_class == tee_market_api::provider_code_approval::EVENT_CLASS }));
        raw = testing::applied(&raw, &approval);
        assert!(raw.ends_with(&footer));
        let configured = mining_root::State::from_bytes(&raw[..raw.len() - footer.len()]).unwrap();
        assert!(configured.votes.listed.is_empty());
        assert_eq!(configured.votes.boosts_codes.len(), 1);
        assert_eq!(configured.votes.boosts_codes[0].code, selected);
        assert!(configured.votes.boosts_codes[0].from_epoch <= 1000);
        configured
    } else {
        fresh_root()
    };
    use tee_market_api::provider_admission::{EVENT_CLASS, EVENT_NAME, FIELD_NAME};
    let proofs = [admission(1, 6800), admission(2, 7020)];
    let mut input = raw_with_native_reads(
        &start,
        &c,
        vec![
            (
                authority,
                EVENT_CLASS,
                proofs
                    .iter()
                    .map(|p| {
                        (
                            EVENT_NAME,
                            authority,
                            p.time,
                            common::event_fields(&[(
                                FIELD_NAME,
                                EventValue::Data(p.admission.to_bytes()),
                            )]),
                        )
                    })
                    .collect(),
            ),
            (
                root_address,
                tee_market_api::ROOT_REWARD_READY_CLASS,
                vec![(
                    tee_market_api::event::ROOT_REWARD_READY,
                    root_address,
                    6700,
                    ready_fields,
                )],
            ),
        ],
    );
    input[220..252].copy_from_slice(&selected);
    let decoded = decode_message_input(&input).unwrap();
    assert_eq!(decoded.selected_code_id, selected);
    let paid = Boosts::process_message(decoded);
    assert_eq!(paid.status_code, 0);
    emit(
        "boosts",
        "tagged-paid",
        &input,
        &encode_message_output(&paid).unwrap(),
        tee_market_api::BOOSTS_PAID_FUEL / FEE_UNIT,
    );
    let [tap] = sent(&paid, method::ROOT_GET_TAP).try_into().unwrap();
    let tap: &OutboundIntent = tap;
    let args = TapInput::from_body(&tap.body).unwrap();
    assert_eq!((args.epoch, args.amount, args.level), (1000, 2, 2));
    let s = testing::applied(&start, &paid);
    assert_eq!(state(&s).taps.len(), 1);
    // Transferable reward config and an already-effective aggregate cut,
    // exactly as existing Root native fixtures. Actual get_tap creates the
    // frozen epoch/basic reward; another member supplies two paid units.
    root_state.reward.reward_adjustment = 1;
    root_state.reward.calc_reward_num = 1;
    root_state.reward.reward_last_time = 7201;
    root_state.levels[2] = 2;
    let mut root_raw = root_state.to_bytes();
    if tagged {
        // Only the existing lawful two-member aggregate is supplied as a
        // fixture. Keep the actual constructor's empty journal and mode.
        root_raw[0] |= 0x40;
        root_raw.extend_from_slice(&footer);
    }
    assert_eq!(args.code, selected);
    assert_eq!(tap.destination, avm(root_address));
    let execute_tap = |raw: &[u8], sender: Address, body: Vec<u8>| {
        let mut c = Call::new(
            avm(root_address),
            Caller::Internal(avm(sender)),
            method::ROOT_GET_TAP,
            body,
            7201,
        );
        c.seq_no = 1100;
        c.value = tap
            .extra
            .iter()
            .map(|x| (x.currency_id, x.amount))
            .collect();
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        c.fuel = tap.fuel_fee_shells;
        let input = testing::raw_input(raw, &c);
        let (o, mints) = MiningRoot::process_mint_message(decode_message_input(&input).unwrap());
        assert_eq!(o.status_code, 0, "{o:?}");
        assert!(mints.is_empty());
        emit(
            "mining_root",
            if sender == boosts_address {
                "tagged-first-tap"
            } else {
                "tagged-second-tap"
            },
            &input,
            &encode_mint_output(&o, &mints).unwrap(),
            c.fuel / FEE_UNIT,
        );
        assert!(!o
            .event_intents
            .iter()
            .any(|e| e.event_name == tee_market_api::event::ROOT_INELIGIBLE));
        testing::applied(raw, &o)
    };
    root_raw = execute_tap(&root_raw, boosts_address, tap.body.clone());
    let other_key = [0x71; 32];
    let other = k1::boosts(&network, &k1::wallet(&network, &other_key));
    root_raw = execute_tap(
        &root_raw,
        other,
        TapInput {
            wallet_key: other_key,
            ..args
        }
        .to_body(),
    );
    let root_snapshot =
        mining_root::State::from_bytes(&root_raw[..root_raw.len() - footer.len()]).unwrap();
    if tagged {
        assert!(root_raw.ends_with(&footer));
        assert!(root_snapshot.votes.listed.is_empty());
    }
    let epoch = root_snapshot.taps.iter().find(|e| e.epoch == 1000).unwrap();
    assert_eq!(epoch.taps[2], 4);
    assert_eq!(epoch.basic_reward, 330);
    let mut roll = at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 3001, RICH);
    roll.to = avm(boosts_address);
    roll.from = Caller::Internal(avm(wallet_address));
    roll.time = 7202;
    roll.fuel = MINING_FUEL;
    let mut raw = testing::raw_input(&s, &roll);
    raw[220..252].copy_from_slice(&selected);
    let out = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0);
    emit(
        "boosts",
        "tagged-claim-send",
        &raw,
        &encode_message_output(&out).unwrap(),
        MINING_FUEL / FEE_UNIT,
    );
    let after = testing::applied(&s, &out);
    let claims = requests_to(&out, root_address);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].portions.len(), 1);
    assert_eq!(claims[0].portions[0].amount, 2);
    assert_eq!(claims[0].epoch, 1000);
    assert_eq!(claims[0].code, selected);
    assert!(state(&after).taps.is_empty() && state(&after).old_taps.is_empty());
    let [m] = sent(&out, method::ROOT_TAP_REWARD).try_into().unwrap();
    let m: &OutboundIntent = m;
    let mint = |name: &str, body: Vec<u8>| {
        let mut c = Call::new(
            avm(root_address),
            Caller::Internal(avm(boosts_address)),
            method::ROOT_TAP_REWARD,
            body,
            7202,
        );
        c.seq_no = 3001;
        c.value = m.extra.iter().map(|x| (x.currency_id, x.amount)).collect();
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        c.fuel = m.fuel_fee_shells;
        let raw = testing::raw_input(&root_raw, &c);
        let (o, mints) = MiningRoot::process_mint_message(decode_message_input(&raw).unwrap());
        assert_eq!(o.status_code, 0, "{o:?}");
        let reward = mints
            .iter()
            .filter(|x| x.currency_id == NACKL_CURRENCY_ID)
            .map(|x| x.amount)
            .sum::<u128>();
        emit(
            "mining_root",
            name,
            &raw,
            &encode_mint_output(&o, &mints).unwrap(),
            c.fuel / FEE_UNIT,
        );
        (o, reward)
    };
    let (claim, actual) = mint("tagged-actual-165", m.body.clone());
    assert_eq!(actual, 165);
    let mut split = claims[0].clone();
    let mut half = split.portions[0];
    half.amount = 1;
    split.portions = vec![half, half];
    let (_, hypothetical) = mint("tagged-split-reference-164", split.to_body());
    assert_eq!(hypothetical, 164);
    let share = claim
        .event_intents
        .iter()
        .find(|e| e.event_name == tee_market_api::event::ROOT_SHARE)
        .unwrap();
    assert_eq!(testing::field(share, "portions"), Some(1));
    assert_eq!(testing::field(share, "amount"), Some(165));
}

#[test]
fn ordinary_credit_preserves_unrelated_vote_custody_and_roll() {
    // Normal authenticated credit actions, with a retained valid voting
    // section. Compare the existing full decoder to the borrowed patch path.
    let mut vectors = String::new();
    for (label, active) in [("small", 8), ("history", 650)] {
        let mut st = large_level_callback_state(8, active, 4, false);
        st.epoch_start = 1000;
        st.epoch_start_old = 0;
        st.old_taps = st.taps.split_off(4);
        st.old_taps_code = st.taps_code;
        st.level = 89;
        st.locked = 100;
        st.migration = None;
        let membership = st.membership.as_mut().unwrap();
        membership.pending = None;
        membership.unlocked = 0;
        membership.imported = 0;
        let raw_state = callback_state_raw(&st);
        let host_mode = if raw_state.len() <= 65_536 {
            StateOutputMode::FullReplace
        } else {
            StateOutputMode::DataPatchList
        };
        let mut counts = at(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, NOW.into(), u64::from(NOW) + 60),
            1010,
            RICH,
        );
        counts.time = NOW + 60;
        counts.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
        let mut idle = at(
            root(),
            method::BOOSTS_IDLE_CREDIT,
            IdleCredit {
                earned_from: NOW.into(),
                earned_to: u64::from(NOW) + 60,
            }
            .to_body(),
            1010,
            RICH,
        );
        idle.time = NOW + 60;
        let mut reward = reply(0, 4, 7);
        reward.seq_no = 3010;
        reward.balance = vec![(NACKL_CURRENCY_ID, 107), (SHELL_CURRENCY_ID, RICH)];
        for (kind, mut c) in [
            ("counts", counts),
            ("idle-reply", idle),
            ("reward-roll", reward),
        ] {
            c.fuel = MINING_FUEL;
            let raw = |mode| {
                let mut c = c.clone();
                c.mode = mode;
                #[cfg(feature = "provider-eligibility-prototype")]
                if c.method == method::BOOSTS_COUNTS {
                    let (authority, proof) = complete_time_fixture(&c, PROVIDER);
                    return raw_with_time_proof(
                        &raw_state,
                        &c,
                        authority,
                        &[proof],
                        false,
                        Some((root(), vec![code_approval_fixture(0)])),
                    );
                }
                testing::raw_input(&raw_state, &c)
            };
            let execute = |raw: &[u8]| Boosts::process_message(decode_message_input(raw).unwrap());
            let full = execute(&raw(StateOutputMode::FullReplace));
            let partial = execute(&raw(StateOutputMode::DataPatchList));
            assert_eq!(full.status_code, 0, "{kind} {label}");
            assert_eq!(partial.status_code, 0, "{kind} {label}");
            let after = testing::applied(&raw_state, &partial);
            assert_eq!(after, testing::applied(&raw_state, &full));
            let updated = state(&after);
            assert_eq!(updated.votes, st.votes);
            assert_eq!(updated.pending_votes, st.pending_votes);
            if kind == "reward-roll" {
                assert_eq!(updated.locked, 107);
                assert_eq!(sent(&partial, method::ROOT_TAP_REWARD).len(), 2);
                assert!(updated.taps.is_empty() && updated.old_taps.is_empty());
            } else {
                #[cfg(feature = "provider-eligibility-prototype")]
                assert_eq!(updated.balance, st.balance + 60);
                if kind == "idle-reply" {
                    assert_eq!(updated.balance, st.balance + 60);
                }
            }
            let mut effects = partial.clone();
            effects.state_update = full.state_update.clone();
            assert_eq!(
                encode_message_output(&effects).unwrap(),
                encode_message_output(&full).unwrap()
            );
            let frame = raw(host_mode);
            let out = execute(&frame);
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            vectors+=&format!("{{\"name\":\"{kind}-{label}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":2000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"2\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}\n",hex(&frame),hex(&encode_message_output(&out).unwrap()));
            println!(
                "{kind}-{label}: state={} output={}",
                raw_state.len(),
                encode_message_output(&out).unwrap().len()
            );
        }
    }
    if let Some(path) = std::env::var_os("BOOSTS_ORDINARY_CREDIT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn ordinary_credit_leaves_native_vote_restoration_for_vote_decoder() {
    // Prior native vote completion/refusal leaves its fixed record untouched;
    // ordinary credit must neither lose nor settle that custody a second time.
    let mut st = large_level_callback_state(8, 2, 4, false);
    st.epoch_start = 1000;
    st.pending_votes[0].record = st.votes[0];
    let mut raw = callback_state_raw(&st);
    let (start, n) = pending_array(&raw).unwrap();
    assert_eq!(n, 4);
    raw[start + VoteRecord::BYTES] = 3;
    raw[start + PENDING_VOTE_BYTES + VoteRecord::BYTES] = 2;
    let mut c = reply(0, 1, 7);
    c.seq_no = 1010;
    c.balance = vec![(NACKL_CURRENCY_ID, 7), (SHELL_CURRENCY_ID, RICH)];
    let full = testing::call::<Boosts>(&raw, c.clone());
    assert_eq!(full.status_code, 0);
    c.mode = StateOutputMode::DataPatchList;
    let patch =
        Boosts::process_message(decode_message_input(&testing::raw_input(&raw, &c)).unwrap());
    assert_eq!(patch.status_code, 0);
    let a = testing::applied(&raw, &full);
    let b = testing::applied(&raw, &patch);
    assert_ne!(a, b);
    assert_eq!(state(&a), state(&b));
    assert_eq!(state(&b).locked, state(&raw).locked + 7);
    let mut effects = patch;
    effects.state_update = full.state_update.clone();
    assert_eq!(
        encode_message_output(&effects).unwrap(),
        encode_message_output(&full).unwrap()
    );
    // Even the fast no-earned COUNTS must preserve existing FullReplace
    // normalization of the real native restoration records.
    let c = at(
        wallet(),
        method::BOOSTS_COUNTS,
        BoostsCounts {
            offers: 2,
            deals: 1,
            earned_from: 0,
            earned_to: 0,
            endpoint: [0; 32],
            wallet_key: KEY,
        }
        .to_body(),
        1010,
        RICH,
    );
    let frame = testing::raw_input(&raw, &c);
    let input = decode_message_input(&frame).unwrap();
    let oracle = common::respond(&input, process_work(&input, false));
    let full = Boosts::process_message(input);
    assert_eq!(full.status_code, 0);
    assert_eq!(
        encode_message_output(&full).unwrap(),
        encode_message_output(&oracle).unwrap()
    );
}

#[test]
fn ordinary_full_credit_keeps_valid_vote_insertion_order() {
    // Existing accepted vote records have no required sort order.
    let mut st = large_level_callback_state(8, 8, 4, false);
    st.epoch_start = 1000;
    st.votes.rotate_left(3);
    let raw = callback_state_raw(&st);
    let mut c = reply(0, 1, 7);
    c.seq_no = 1010;
    c.balance = vec![(NACKL_CURRENCY_ID, 7), (SHELL_CURRENCY_ID, RICH)];
    let frame = testing::raw_input(&raw, &c);
    let input = decode_message_input(&frame).unwrap();
    let oracle = common::respond(&input, process_work(&input, false));
    let actual = Boosts::process_message(input);
    assert_eq!(actual.status_code, 0);
    assert_eq!(
        encode_message_output(&actual).unwrap(),
        encode_message_output(&oracle).unwrap()
    );
    let updated = state(&testing::applied(&raw, &actual));
    assert_eq!(updated.votes, st.votes);
    assert_eq!(updated.pending_votes, st.pending_votes);
}

/// Actual Root self-preparation evidence changes only the outgoing native
/// reserve; the original accepted work, claim body, mint and protected hold
/// are identical to the no-proof fallback.
#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn actual_root_prepared_proof_discounts_only_the_actual_claim_send() {
    use avm_contract_sdk::MintContract;
    use mining_root::MiningRoot;
    use tee_market_api::{
        provider_admission::{EVENT_CLASS, EVENT_NAME, FIELD_NAME, PROVIDER_ELIGIBILITY_PACKAGE},
        root_claim_fuel, root_claim_funding, root_claim_ready_fuel, ROOT_EPOCH_PREPARED_CLASS,
        ROOT_GET_TAP_ROUTE,
    };
    let selected = wallet::boosts_code().selected_code_id;
    let admin = Caller::Internal(avm(k1::multisig(&shared())));
    let initialized = testing::init::<MiningRoot>(Call::new(
        avm(root()),
        admin,
        0,
        envelope(
            shared().ids.packages.mining_root,
            shared().gosh,
            k1::MINING_ROOT_SALT,
            &k1::root_init(&shared()),
        ),
        NOW,
    ));
    assert_eq!(initialized.status_code, 0);
    let mut r = testing::state(&initialized);
    let mut reward = tee_market_api::RewardConfig::genesis(NOW);
    reward.reward_adjustment = 1_000_000;
    reward.calc_reward_num = 1;
    reward.reward_last_time = NOW;
    reward.min_reward_period = 100_000;
    let config = testing::call::<MiningRoot>(
        &r,
        Call::new(
            avm(root()),
            admin,
            method::ROOT_SET_PARAMS,
            reward.to_body(),
            NOW,
        ),
    );
    assert_eq!(config.status_code, 0);
    let ready = config
        .event_intents
        .iter()
        .find(|e| e.event_class == tee_market_api::ROOT_REWARD_READY_CLASS)
        .unwrap()
        .fields_binary
        .clone();
    r = testing::applied(&r, &config);
    let approved = testing::call::<MiningRoot>(
        &r,
        Call::new(
            avm(root()),
            admin,
            method::ROOT_SET_BOOSTS_CODES,
            vec![selected].to_body(),
            NOW,
        ),
    );
    assert_eq!(approved.status_code, 0);
    r = testing::applied(&r, &approved);
    let deployed = deploy_by(Caller::Internal(avm(wallet())));
    assert_eq!(deployed.status_code, 0);
    let mut s = testing::state(&deployed);
    let join = sent(&deployed, method::ROOT_INITIAL_JOIN)[0];
    let (next, accepted) = root_receive_effect(&r, join, 100);
    assert_eq!(accepted.status_code, 0);
    r = next;
    let confirmation = sent(&accepted, method::BOOSTS_INITIAL_JOINED)[0];
    let out = call(
        &s,
        at(
            root(),
            confirmation.method_id,
            confirmation.body.clone(),
            101,
            RICH,
        ),
    );
    assert_eq!(out.status_code, 0);
    s = testing::applied(&s, &out);
    let authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    let proof = observed_admission(PROVIDER, 1, 0);
    let hold = root_claim_funding(1, 1);
    let immediate = ROOT_GET_TAP_ROUTE + ROOT_FEE;
    let mut c = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 100),
        1100,
        hold + immediate,
    );
    c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_PAID_ATTACHMENT)];
    c.fuel = tee_market_api::BOOSTS_PAID_FUEL;
    let (c, _) = minute_paid_fixture(&c).unwrap();
    let mut raw = raw_with_native_reads(
        &s,
        &c,
        vec![
            (
                authority,
                EVENT_CLASS,
                vec![(
                    EVENT_NAME,
                    authority,
                    proof.time,
                    common::event_fields(&[(
                        FIELD_NAME,
                        EventValue::Data(proof.admission.to_bytes()),
                    )]),
                )],
            ),
            (
                root(),
                tee_market_api::ROOT_REWARD_READY_CLASS,
                vec![(tee_market_api::event::ROOT_REWARD_READY, root(), NOW, ready)],
            ),
        ],
    );
    raw[220..252].copy_from_slice(&selected);
    let paid = Boosts::process_message(decode_message_input(&raw).unwrap());
    assert_eq!(paid.status_code, 0);
    assert_eq!(
        testing::field(
            paid.event_intents
                .iter()
                .find(|e| e.event_name == event::PAID)
                .unwrap(),
            "free_shell"
        ),
        Some(0)
    );
    s = testing::applied(&s, &paid);
    assert_eq!(claim_keep(&state(&s)), hold);
    let tap = sent(&paid, method::ROOT_GET_TAP)[0];
    let mut root_call = paying(
        Call::new(
            tap.destination,
            Caller::Internal(avm(me())),
            tap.method_id,
            tap.body.clone(),
            NOW,
        ),
        &tap.extra,
    );
    root_call.seq_no = 1100;
    root_call.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    root_call.fuel = tap.fuel_fee_shells;
    root_call.mode = StateOutputMode::DataPatchList;
    let applied = testing::call::<MiningRoot>(&r, root_call);
    assert_eq!(applied.status_code, 0);
    let prep = sent(&applied, method::ROOT_PREPARE_EPOCH)[0];
    r = testing::applied(&r, &applied);
    let mut prep_call = paying(
        Call::new(
            prep.destination,
            Caller::Internal(avm(root())),
            prep.method_id,
            prep.body.clone(),
            NOW + 1,
        ),
        &prep.extra,
    );
    prep_call.seq_no = 1101;
    prep_call.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    prep_call.fuel = prep.fuel_fee_shells;
    prep_call.mode = StateOutputMode::DataPatchList;
    let prepared = testing::call::<MiningRoot>(&r, prep_call);
    assert_eq!(prepared.status_code, 0);
    let event = prepared
        .event_intents
        .iter()
        .find(|e| e.event_class == ROOT_EPOCH_PREPARED_CLASS)
        .unwrap();
    assert_eq!(event.event_name, tee_market_api::event::ROOT_EPOCH_PREPARED);
    assert_eq!(event.topics, vec![root().0.to_vec()]);
    let prepared_fields = event.fields_binary.clone();
    r = testing::applied(&r, &prepared);
    let mut c = at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 3000, hold);
    c.time = NOW + 600;
    c.fuel = MINING_FUEL;
    c.value.clear();
    let raw_missing = testing::raw_input(&s, &c);
    let raw_proof = raw_with_native_reads(
        &s,
        &c,
        vec![(
            root(),
            ROOT_EPOCH_PREPARED_CLASS,
            vec![(
                tee_market_api::event::ROOT_EPOCH_PREPARED,
                root(),
                NOW + 1,
                prepared_fields,
            )],
        )],
    );
    let run = |raw: &[u8]| Boosts::process_message(decode_message_input(raw).unwrap());
    let missing = run(&raw_missing);
    let evicted = raw_with_native_reads(&s, &c, vec![(root(), ROOT_EPOCH_PREPARED_CLASS, vec![])]);
    assert_eq!(run(&evicted), missing);
    let proof = PreparedEpochs::read(&decode_message_input(&raw_proof).unwrap(), root());
    assert!(proof.contains(1000));
    assert!(!proof.contains(2000));
    let discounted = run(&raw_proof);
    assert_eq!(missing.status_code, 0);
    assert_eq!(discounted.status_code, 0);
    assert_eq!(
        testing::applied(&s, &missing),
        testing::applied(&s, &discounted)
    );
    let full = sent(&missing, method::ROOT_TAP_REWARD)[0];
    let low = sent(&discounted, method::ROOT_TAP_REWARD)[0];
    assert_eq!(full.body, low.body);
    assert_eq!(full.extra, low.extra);
    assert_eq!(missing.event_intents, discounted.event_intents);
    assert_eq!(missing.callback_intents, discounted.callback_intents);
    assert_eq!(full.fuel_fee_shells, root_claim_fuel(1, 1));
    assert_eq!(low.fuel_fee_shells, root_claim_ready_fuel(1, 1));
    assert!(full.fuel_fee_shells > low.fuel_fee_shells);
    let receive_claim = |out: &OutboundIntent| {
        let mut c = paying(
            Call::new(
                out.destination,
                Caller::Internal(avm(me())),
                out.method_id,
                out.body.clone(),
                NOW + 600,
            ),
            &out.extra,
        );
        c.seq_no = 3000;
        c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
        c.fuel = out.fuel_fee_shells;
        c.mode = StateOutputMode::DataPatchList;
        let raw = testing::raw_input(&r, &c);
        MiningRoot::process_mint_message(decode_message_input(&raw).unwrap())
    };
    let (one, minted_one) = receive_claim(full);
    let (two, minted_two) = receive_claim(low);
    assert_eq!(one.status_code, 0);
    assert_eq!(two.status_code, 0);
    assert!(!minted_one.is_empty());
    assert_eq!(minted_one, minted_two);
    assert_eq!(one, two);
    // The existing purchase still validates its exact catalog snapshot;
    // an additional canonical prepared-root read is not a catalog series.
    let purchase_state = installed(0, PRICES[0]);
    let purchase_call = buy_at(0, 1, NOW + 600, 3000);
    let series = EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: series_class(1),
        event_name: SERIES_EVENT.into(),
        topics: vec![],
        fields_binary: common::event_fields(&[(
            "levels",
            EventValue::Data(pack_series(&initial_series(1).unwrap()).to_vec()),
        )]),
    };
    let normal = testing::call_with_events::<Boosts>(
        &purchase_state,
        purchase_call.clone(),
        &[(catalog(), series.clone())],
    );
    let extra = testing::call_with_events::<Boosts>(
        &purchase_state,
        purchase_call,
        &[(catalog(), series), (root(), event.clone())],
    );
    assert_eq!(normal.status_code, 0);
    assert_eq!(normal, extra);
    if let Some(path) = std::env::var_os("BOOSTS_PREPARED_DISCOUNT_VECTORS") {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut vectors = String::new();
        for (name, raw, out) in [
            ("actual-claim-missing-proof", raw_missing, missing),
            ("actual-claim-prepared-proof", raw_proof, discounted),
        ] {
            vectors += &format!(
                r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":2000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"2","route":"paid","remainder":"burn"}}}}"#,
                hex(&raw),
                hex(&encode_message_output(&out).unwrap())
            );
            vectors.push('\n');
        }
        std::fs::write(path, vectors).unwrap();
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn export_ordinary_credit_after_real_native_work_history() {
    use avm_contract_sdk::MintContract;
    use mining_root::MiningRoot;
    use tee_market_api::{
        provider_admission::{EVENT_CLASS, EVENT_NAME, FIELD_NAME, PROVIDER_ELIGIBILITY_PACKAGE},
        provider_code_approval as code,
    };
    // Existing sustained positive-work fixture: 50 accepted reports in each
    // of two epochs. No preloaded work arrays, no refused/oversized messages.
    let selected = wallet::boosts_code().selected_code_id;
    let admin = Caller::Internal(avm(k1::multisig(&shared())));
    let initialized = testing::init::<MiningRoot>(Call::new(
        avm(root()),
        admin,
        0,
        envelope(
            shared().ids.packages.mining_root,
            shared().gosh,
            k1::MINING_ROOT_SALT,
            &k1::root_init(&shared()),
        ),
        NOW,
    ));
    assert_eq!(initialized.status_code, 0);
    let mut r = testing::state(&initialized);
    let mut reward = tee_market_api::RewardConfig::genesis(NOW);
    reward.reward_adjustment = 1_000_000;
    reward.calc_reward_num = 1;
    reward.reward_last_time = NOW;
    reward.min_reward_period = 100_000;
    let config = testing::call::<MiningRoot>(
        &r,
        Call::new(
            avm(root()),
            admin,
            method::ROOT_SET_PARAMS,
            reward.to_body(),
            NOW,
        ),
    );
    assert_eq!(config.status_code, 0);
    let ready = config
        .event_intents
        .iter()
        .find(|e| e.event_class == tee_market_api::ROOT_REWARD_READY_CLASS)
        .unwrap()
        .fields_binary
        .clone();
    r = testing::applied(&r, &config);
    let approved = testing::call::<MiningRoot>(
        &r,
        Call::new(
            avm(root()),
            admin,
            method::ROOT_SET_BOOSTS_CODES,
            vec![selected].to_body(),
            NOW,
        ),
    );
    assert_eq!(approved.status_code, 0);
    let approval = approved
        .event_intents
        .iter()
        .find(|e| e.event_class == code::EVENT_CLASS)
        .unwrap()
        .fields_binary
        .clone();
    r = testing::applied(&r, &approved);
    let deployed = deploy_by(Caller::Internal(avm(wallet())));
    assert_eq!(deployed.status_code, 0);
    let mut s = testing::state(&deployed);
    let join = sent(&deployed, method::ROOT_INITIAL_JOIN)[0];
    let (next, accepted) = root_receive_effect(&r, join, 100);
    assert_eq!(accepted.status_code, 0);
    r = next;
    let confirmation = sent(&accepted, method::BOOSTS_INITIAL_JOINED)[0];
    let out = call(
        &s,
        at(
            root(),
            confirmation.method_id,
            confirmation.body.clone(),
            101,
            RICH,
        ),
    );
    assert_eq!(out.status_code, 0);
    s = testing::applied(&s, &out);
    assert_eq!(state(&s).root_level, Some(0));
    let authority = k1::provider_eligibility(&root(), &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
    let proof = observed_admission(PROVIDER, 1, 0);
    let proof_fields =
        common::event_fields(&[(FIELD_NAME, EventValue::Data(proof.admission.to_bytes()))]);
    let provider_read = || {
        (
            authority,
            EVENT_CLASS,
            vec![(EVENT_NAME, authority, proof.time, proof_fields.clone())],
        )
    };
    let run_boosts = |raw: &[u8]| Boosts::process_message(decode_message_input(raw).unwrap());
    // Compare the borrowed patch representation with the unmodified decoded
    // full-replace execution, including the exact ordered claim bodies,
    // native funding, event intents, and the complete resulting state.
    let equivalent = |prior: &[u8], raw: &[u8]| {
        let mut frame = raw.to_vec();
        frame[252] = 0;
        let decoded = decode_message_input(&frame).unwrap();
        let oracle = common::respond(&decoded, process_work(&decoded, false));
        let full = run_boosts(&frame);
        assert_eq!(full.status_code, 0);
        assert_eq!(
            encode_message_output(&full).unwrap(),
            encode_message_output(&oracle).unwrap()
        );
        frame[252] = 1;
        let mut patch = run_boosts(&frame);
        assert_eq!(patch.status_code, 0);
        assert_eq!(
            testing::applied(prior, &patch),
            testing::applied(prior, &full)
        );
        patch.state_update = full.state_update.clone();
        assert_eq!(
            encode_message_output(&patch).unwrap(),
            encode_message_output(&full).unwrap()
        );
        full
    };
    for epoch in [1_000, 2_000] {
        for k in 0..50 {
            let mut c = at(
                wallet(),
                method::BOOSTS_PAID,
                delivery_body(u64::from(epoch + k), 100),
                epoch + k,
                RICH,
            );
            c.created_lt = u64::from(epoch + k);
            c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_PAID_ATTACHMENT)];
            c.fuel = tee_market_api::BOOSTS_PAID_FUEL;
            let (c, _) = minute_paid_fixture(&c).unwrap();
            let mut input = raw_with_native_reads(
                &s,
                &c,
                vec![
                    provider_read(),
                    (
                        root(),
                        tee_market_api::ROOT_REWARD_READY_CLASS,
                        vec![(
                            tee_market_api::event::ROOT_REWARD_READY,
                            root(),
                            NOW,
                            ready.clone(),
                        )],
                    ),
                ],
            );
            input[220..252].copy_from_slice(&selected);
            let paid = run_boosts(&input);
            assert_eq!(paid.status_code, 0);
            assert_eq!(sent(&paid, method::ROOT_GET_TAP).len(), 1);
            assert!(requests(&paid).is_empty());
            let tap = sent(&paid, method::ROOT_GET_TAP)[0];
            let (next, out) = root_receive_effect(&r, tap, epoch + k);
            assert_eq!(out.status_code, 0);
            assert!(names(&out).contains(&tee_market_api::event::ROOT_TAP));
            r = next;
            s = testing::applied(&s, &paid);
        }
    }
    let held = state(&s);
    assert_eq!((held.old_taps.len(), held.taps.len()), (50, 50));
    let mut vectors = String::new();
    let mut emit = |name: &str, raw: &[u8], out: &MessageOutput| {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        vectors+=&format!("{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":16000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"16\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}\n",hex(raw),hex(&encode_message_output(out).unwrap()));
    };
    let counts_frame = |seq: u32| {
        let mut c = at(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, NOW.into(), u64::from(NOW) + 60),
            seq,
            RICH,
        );
        c.time = NOW + 60;
        c.fuel = tee_market_api::BOOSTS_CREDIT_FUEL;
        c.value = Vec::new();
        let mut raw = raw_with_native_reads(
            &s,
            &c,
            vec![
                provider_read(),
                (
                    root(),
                    code::EVENT_CLASS,
                    vec![(code::EVENT_NAME, root(), NOW, approval.clone())],
                ),
            ],
        );
        raw[220..252].copy_from_slice(&selected);
        raw
    };
    // Same-epoch ordinary signal: the actual retained work and each claim
    // funding obligation remain byte-for-byte identical. The full-image
    // native mode is the host mode for this small genuine state; exercise
    // the patch-mode branch separately to prove codec/effect parity.
    let layout = CreditWork::layout(&s[1..]).unwrap();
    assert!(!layout.needs_roll(2_000));
    assert_eq!(
        BorrowedWork::new(layout).claim_reserve(&s[1..]),
        layout.current.funding(&s[1..]) + layout.old.funding(&s[1..])
    );
    assert!(layout.needs_roll(3_000));
    let full_raw = counts_frame(2_100);
    let full = run_boosts(&full_raw);
    let mut patch_raw = full_raw.clone();
    patch_raw[252] = 1;
    let patch = run_boosts(&patch_raw);
    assert_eq!(full.status_code, 0);
    assert_eq!(patch.status_code, 0);
    assert!(requests(&full).is_empty() && requests(&patch).is_empty());
    let full_state = testing::applied(&s, &full);
    let patch_state = testing::applied(&s, &patch);
    assert_eq!(full_state, patch_state);
    let updated = state(&patch_state);
    assert_eq!(updated.taps, held.taps);
    assert_eq!(updated.old_taps, held.old_taps);
    assert_eq!(updated.balance, held.balance + 60);
    assert_eq!(updated.credited_through, u64::from(NOW) + 60);
    assert!(sent(&patch, method::ROOT_IDLE).is_empty());
    assert_eq!(
        (updated.taps_code, updated.old_taps_code),
        (held.taps_code, held.old_taps_code)
    );
    let mut effects = patch.clone();
    effects.state_update = full.state_update.clone();
    assert_eq!(
        encode_message_output(&effects).unwrap(),
        encode_message_output(&full).unwrap()
    );
    emit(
        "ordinary-counts-same-epoch-real-work-full",
        &full_raw,
        &full,
    );
    emit(
        "ordinary-counts-same-epoch-real-work-patch",
        &patch_raw,
        &patch,
    );
    // Routine counts with no earned interval use only the two fixed fields.
    let no_earn_frame = |prior: &[u8], seq: u32| {
        let mut c = at(
            wallet(),
            method::BOOSTS_COUNTS,
            BoostsCounts {
                offers: 2,
                deals: 1,
                earned_from: 0,
                earned_to: 0,
                endpoint: [0; 32],
                wallet_key: KEY,
            }
            .to_body(),
            seq,
            RICH,
        );
        c.value = Vec::new();
        c.fuel = tee_market_api::BOOSTS_CREDIT_FUEL;
        let mut raw = testing::raw_input(prior, &c);
        raw[220..252].copy_from_slice(&selected);
        raw
    };
    let normal = equivalent(&s, &no_earn_frame(&s, 2_100));
    let ordinary = state(&testing::applied(&s, &normal));
    assert_eq!(
        (ordinary.offers, ordinary.deals, ordinary.balance),
        (2, 1, held.balance)
    );
    assert_eq!(names(&normal), [event::COUNTERS]);
    assert!(normal.outbound_intents.is_empty());
    // Ordinary later offer/count signal on a legitimate saved history. The
    // independent single-call variant covers two already funded claim sends.
    let raw = counts_frame(4_000);
    let out = equivalent(&s, &raw);
    assert_eq!(out.status_code, 0);
    let claims = requests(&out);
    assert_eq!(claims.len(), 2);
    assert!(claims.iter().all(|c| c.portions.len() == 50));
    let after = testing::applied(&s, &out);
    assert_eq!(state(&after).portions(), 0);
    assert_eq!(state(&after).balance, held.balance + 60);
    assert!(sent(&out, method::ROOT_IDLE).is_empty());
    emit("ordinary-counts-two-funded-claims", &raw, &out);
    let normal = equivalent(&after, &no_earn_frame(&after, 4_000));
    assert_eq!(names(&normal), [event::COUNTERS]);
    assert!(normal.outbound_intents.is_empty());
    // Normal consecutive epochs: first counts rolls one claim, then actual
    // Root mint replies while the next retained epoch's claim becomes due.
    let raw = counts_frame(3_000);
    let out = equivalent(&s, &raw);
    assert_eq!(out.status_code, 0);
    assert_eq!(requests(&out).len(), 1);
    assert_eq!(requests(&out)[0].portions.len(), 50);
    emit("ordinary-counts-one-funded-claim", &raw, &out);
    let after = testing::applied(&s, &out);
    assert_eq!(state(&after).portions(), 50);
    let request = sent(&out, method::ROOT_TAP_REWARD)[0];
    let mut c = paying(
        Call::new(
            request.destination,
            Caller::Internal(avm(me())),
            request.method_id,
            request.body.clone(),
            NOW + 60,
        ),
        &request.extra,
    );
    c.seq_no = 3000;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    c.fuel = request.fuel_fee_shells;
    let (minted, mints) = MiningRoot::process_mint_message(
        decode_message_input(&testing::raw_input(&r, &c)).unwrap(),
    );
    assert_eq!(minted.status_code, 0);
    assert!(!mints.is_empty());
    let payout = sent(&minted, method::BOOSTS_NACKL)[0];
    let amount = mints[0].amount;
    assert!(amount > 0);
    assert_eq!(payout.extra, mints);
    let before = state(&after);
    let mut c = paying(
        at(root(), payout.method_id, payout.body.clone(), 4_000, RICH),
        &payout.extra,
    );
    c.time = NOW + 120;
    c.fuel = tee_market_api::BOOSTS_CREDIT_FUEL;
    c.balance = vec![(NACKL_CURRENCY_ID, amount), (SHELL_CURRENCY_ID, RICH)];
    let mut raw = testing::raw_input(&after, &c);
    raw[220..252].copy_from_slice(&selected);
    let out = equivalent(&after, &raw);
    assert_eq!(out.status_code, 0);
    let claims = requests(&out);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].portions.len(), 50);
    let next = state(&testing::applied(&after, &out));
    assert_eq!(next.locked, before.locked + amount);
    assert_eq!(next.portions(), 0);
    assert_eq!(next.balance, before.balance);
    emit("ordinary-actual-nackl-reply-next-claim", &raw, &out);
    // One ordinary paid report in each independent retained-history path:
    // same epoch append, previous epoch claim and current-to-old movement,
    // and both prior claims. All exact original work rows survive or claim.
    for (seq, expected_claims, expected_portions) in
        [(2_100, 0, 101), (3_000, 1, 51), (4_000, 2, 1)]
    {
        let mut c = at(
            wallet(),
            method::BOOSTS_PAID,
            delivery_body(u64::from(seq) * 10_000, 100),
            seq,
            RICH,
        );
        c.created_lt = u64::from(seq) * 10_000;
        c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_PAID_ATTACHMENT)];
        c.fuel = tee_market_api::BOOSTS_PAID_FUEL;
        let (c, _) = minute_paid_fixture(&c).unwrap();
        let mut raw = raw_with_native_reads(
            &s,
            &c,
            vec![
                provider_read(),
                (
                    root(),
                    tee_market_api::ROOT_REWARD_READY_CLASS,
                    vec![(
                        tee_market_api::event::ROOT_REWARD_READY,
                        root(),
                        NOW,
                        ready.clone(),
                    )],
                ),
            ],
        );
        raw[220..252].copy_from_slice(&selected);
        let out = equivalent(&s, &raw);
        assert_eq!(requests(&out).len(), expected_claims);
        assert_eq!(
            state(&testing::applied(&s, &out)).portions(),
            expected_portions
        );
        let tap = sent(&out, method::ROOT_GET_TAP)[0];
        let (_, accepted) = root_receive_effect(&r, tap, seq);
        assert_eq!(accepted.status_code, 0);
    }
    println!("ordinary native generated work history: state bytes={}, holds={}, minted positive, all claim/accounting assertions passed",s.len(),held.portions());
    if let Some(path) = std::env::var_os("BOOSTS_REAL_WORK_CREDIT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn due_amount_limb_carries_match_exact_saturating_arithmetic() {
    // Pure arithmetic/codec equivalence: each original row contributes its
    // own full u128 amount, including carries across the stored limbs.
    for amounts in [
        vec![0, 1, u32::MAX as u128, (u32::MAX as u128) + 1],
        vec![u64::MAX as u128, 1, (1u128 << 96) - 1],
        vec![u128::MAX - 1, 1],
        vec![u128::MAX - 1, 2],
        vec![1u128 << 100; MAX_EPOCH_PORTIONS],
    ] {
        let work: Vec<_> = amounts
            .into_iter()
            .enumerate()
            .map(|(i, amount)| Work {
                level: [1, 96, 2, 64, 1][i % 5],
                amount,
                provider: [1; 32],
            })
            .collect();
        let mut raw = Vec::new();
        encode_work_header(work.len(), &[9; 32], &mut raw);
        for row in &work {
            row.encode(&mut raw);
        }
        let slot = WorkSlot::decode(&mut Reader::new(&raw)).unwrap();
        assert_eq!(
            slot.checked_due(&raw).unwrap(),
            (work_levels(&work), work_sum(&work))
        );
    }
}

#[test]
fn checked_due_work_shape_and_amount_match_retained_claim_oracle() {
    // The existing successful retained rows, including legal mixed levels,
    // use exactly the same ordered compact body and saturating event amount.
    for mixed in [false, true] {
        let work: Vec<_> = (0..MAX_EPOCH_PORTIONS)
            .map(|i| Work {
                level: if mixed {
                    (i % (MAX_LEVEL as usize + 1)) as u8
                } else {
                    1
                },
                amount: (i as u128 + 1) * 1_234_567,
                provider: [(i % 251 + 1) as u8; 32],
            })
            .collect();
        let mut raw = Vec::new();
        encode_work_header(work.len(), &[9; 32], &mut raw);
        for row in &work {
            row.encode(&mut raw);
        }
        let slot = WorkSlot::decode(&mut Reader::new(&raw)).unwrap();
        let (levels, amount) = slot.checked_due(&raw).unwrap();
        assert_eq!(levels, work_levels(&work));
        assert_eq!(levels, slot.checked_levels(&raw).unwrap());
        assert_eq!(amount, work_sum(&work));
        let (body, claim_amount) = claim_body(2_000, [7; 32], &work, [9; 32]);
        assert_eq!(
            slot.claim(&raw, 2_000, Some([7; 32]), Some(amount)),
            (Some(body), claim_amount)
        );
    }
}

#[test]
fn streamed_claim_body_matches_canonical_tap_reward_codec_and_sum() {
    for count in [1, 2, 36, MAX_EPOCH_PORTIONS] {
        let work: Vec<_> = (0..count)
            .map(|i| Work {
                level: (i % (MAX_LEVEL as usize + 1)) as u8,
                amount: (i as u128 + 1).saturating_mul(1_234_567),
                provider: [(i % 251 + 1) as u8; 32],
            })
            .collect();
        let epoch = 2_000;
        let wallet_key = [7; 32];
        let code = [9; 32];
        let oracle = TapReward {
            epoch,
            wallet_key,
            portions: work
                .iter()
                .map(|w| tee_market_api::Tap {
                    epoch,
                    level: w.level,
                    amount: w.amount,
                    provider: w.provider,
                })
                .collect(),
            code,
        };
        let (body, amount) = claim_body(epoch, wallet_key, &work, code);
        assert_eq!(body.len(), oracle.to_body().len() - 8 * count);
        assert_eq!(
            u16::from_le_bytes(body[44..46].try_into().unwrap()),
            TapReward::COMPACT_V1 | count as u16
        );
        assert_eq!(amount, work_sum(&work));
        assert_eq!(TapReward::from_body(&body).unwrap(), oracle);
        assert_eq!(TapReward::from_body(&oracle.to_body()).unwrap(), oracle);
    }
    let work = [
        Work {
            level: 0,
            amount: u128::MAX,
            provider: [1; 32],
        },
        Work {
            level: 1,
            amount: 1,
            provider: [2; 32],
        },
    ];
    let (_, amount) = claim_body(2_000, [7; 32], &work, [9; 32]);
    assert_eq!(amount, u128::MAX);
}

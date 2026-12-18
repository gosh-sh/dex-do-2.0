#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{vec, vec::Vec};
use avm_contract_sdk::*;
use common::{addr, amount_of, args, internal_caller, respond, Out, Result};
use tee_market_api::codec::Fixed;
use tee_market_api::{
    event, k1, method, status, Address, Decode, DecodeError, Encode, LevelUpdate, NacklReply,
    Reader, RewardConfig, Shared, TapInput, TapReward, MAMABOARD_LEVELS, MAMABOARD_VECTOR_SIZE,
    MINER_REWARD_DELAY, MINING_DUR_TAP, MINING_FUEL, NACKL_CURRENCY_ID, REWARD_EPOCH_BLOCKS,
    ROLE_MINING_ROOT, SHELL_CURRENCY_ID,
};

pub mod math;
#[cfg(test)]
mod math_oracle;
#[cfg(test)]
mod math_tests;
pub mod vote;

// Set from the built immutable proposal artifact before packaging the root.
pub const MINING_VOTE_WASM_HASH: [u8; 32] =
    k1::hex32("90af5d10f6fda462afb0812e789010b9e6a31ec796aa438aab953b73e60fb30d");
pub const MINING_VOTE_DESCRIPTOR_HASH: [u8; 32] =
    k1::hex32("d6d1f207b4a5fdc8832dbc19e0b6bf5e840870ca343aa4df9d11cae57f3f0762");

pub fn mining_vote_code() -> tee_market_api::StreamCode {
    k1::child_code(&MINING_VOTE_WASM_HASH, &MINING_VOTE_DESCRIPTOR_HASH)
}

/// A build or host without the system mint cannot pay a reward.
pub const MINT_UNAVAILABLE: u32 = 2001;
const REWARD_FORWARDED: &str = "tee.mining_root.reward_forwarded";
const LEGACY_REWARD_BYTES: usize = <Address as Fixed>::LEN + 16 + 8 + 2;
const MAX_ACCOUNT_DATA_BYTES: usize = 4_194_304;
/// Mining root state with the catalog package in the K1 tuple.
const ROLE_CATALOG_MINING_ROOT: u8 = 12;
/// Role flag of a state that carries the vote section before the tail.
const ROLE_VOTES: u8 = 0x80;
const ROLE_ROOT_META: u8 = 0x40;

/// Tap epoch records the root can hold. Records are created only for epochs
/// inside the TVM `MinerRewardDelay` window up to the current epoch (seven
/// epochs) and pruned five at a time, so the cap is never the binding limit
/// in normal operation; it bounds the state independently of the number of
/// sellers. A new record beyond it is refused with `full` before any change.
pub const MAX_TAP_EPOCHS: usize = 32;

/// TVM `TapData` of one epoch: `basicReward` and the per-level `tapData`,
/// which is `uint64[]` there, so a level total never exceeds `u64::MAX`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapEpoch {
    pub epoch: u64,
    pub basic_reward: u128,
    pub taps: [u64; MAMABOARD_LEVELS],
    /// One immutable B array for every claim of this historical epoch.
    /// It is calculated from actual member counts at record creation.
    pub coefficients: [u64; MAMABOARD_VECTOR_SIZE],
}
impl Encode for TapEpoch {
    fn encode(&self, o: &mut Vec<u8>) {
        self.epoch.encode(o);
        self.basic_reward.encode(o);
        for x in self.taps {
            x.encode(o)
        }
        for b in self.coefficients {
            b.encode(o)
        }
    }
}
impl Decode for TapEpoch {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let epoch = r.get()?;
        let basic_reward = r.get()?;
        let mut taps = [0; MAMABOARD_LEVELS];
        for x in &mut taps {
            *x = r.get()?
        }
        let mut coefficients = [0; MAMABOARD_VECTOR_SIZE];
        for b in &mut coefficients {
            *b = r.get()?;
        }
        Ok(Self {
            epoch,
            basic_reward,
            taps,
            coefficients,
        })
    }
}

/// The per-level member counts are fixed-size and the tap history is capped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub total_locked: u128,
    /// Immutable factory selected at deployment, retained across Root upgrades.
    pub vote_code: tee_market_api::StreamCode,
    pub shared: Shared,
    /// K4: once selected code is locked, upgrades are refused forever.
    pub code_locked: bool,
    pub reward: RewardConfig,
    /// TVM `_epochStart`: the newest epoch seen by `get_tap`.
    pub epoch_start: u64,
    pub taps: Vec<TapEpoch>,
    /// Members per mamaboard level. Each Boosts sends every move once; the
    /// signed counts make the result independent of delivery order.
    pub levels: [i64; MAMABOARD_LEVELS],
    pub votes: vote::Votes,
}

impl Encode for State {
    fn encode(&self, out: &mut Vec<u8>) {
        let ids = k1::ids_bytes(&self.shared.ids);
        let role = if ids.len() == k1::LEGACY_IDS_LEN {
            ROLE_MINING_ROOT
        } else {
            ROLE_CATALOG_MINING_ROOT
        };
        (role | ROLE_VOTES | ROLE_ROOT_META).encode(out);
        self.shared.gosh.encode(out);
        out.extend_from_slice(&ids);
        self.shared.root_account.encode(out);
        self.code_locked.encode(out);
        self.reward.encode(out);
        self.epoch_start.encode(out);
        (self.taps.len() as u16).encode(out);
        for t in &self.taps {
            t.encode(out);
        }
        for x in self.levels {
            (x as u64).encode(out);
        }
        let votes = self.votes.to_bytes();
        (votes.len() as u32).encode(out);
        out.extend_from_slice(&votes);
        out.extend_from_slice(b"FACT");
        self.vote_code.encode(out);
        out.extend_from_slice(b"LOCK");
        self.total_locked.encode(out);
    }
}

impl Decode for State {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let role: u8 = r.get()?;
        let ids_len = root_ids_len(role)?;
        let gosh = r.get()?;
        let ids = r.bytes(ids_len)?;
        let ids = if ids_len == k1::LEGACY_IDS_LEN {
            k1::legacy_ids_of(ids)
        } else {
            k1::ids_of(ids)
        };
        let mut shared = k1::shared(&gosh, &ids.ok_or(DecodeError::Invalid)?);
        if role & ROLE_ROOT_META != 0 {
            shared.root_account = r.get()?;
        }
        let code_locked = r.get()?;
        let reward = r.get()?;
        let epoch_start = r.get()?;
        let n: u16 = r.get()?;
        if usize::from(n) > MAX_TAP_EPOCHS {
            return Err(DecodeError::Invalid);
        }
        let mut taps = Vec::with_capacity(n.into());
        for _ in 0..n {
            taps.push(r.get()?);
        }
        let mut levels = [0; MAMABOARD_LEVELS];
        for y in &mut levels {
            *y = r.get::<u64>()? as i64
        }
        let votes = if role & ROLE_VOTES != 0 {
            let n: u32 = r.get()?;
            vote::Votes::from_bytes(r.bytes(n as usize)?)?
        } else {
            vote::Votes::default()
        };
        let vote_code = if r.remaining() >= 4 {
            if r.peek(4) == Some(b"FACT".as_slice()) {
                r.bytes(4)?;
                r.get()?
            } else {
                mining_vote_code()
            }
        } else {
            mining_vote_code()
        };
        let total_locked = if r.peek(4) == Some(b"LOCK".as_slice()) {
            r.bytes(4)?;
            r.get()?
        } else {
            0
        };
        skip_legacy_tail(r)?;
        Ok(Self {
            total_locked,
            vote_code,
            shared,
            code_locked,
            reward,
            epoch_start,
            taps,
            levels,
            votes,
        })
    }
}

impl State {
    pub fn from_bytes(bytes: &[u8]) -> core::result::Result<Self, DecodeError> {
        <Self as Decode>::from_bytes(bytes)
    }
}

fn root_ids_len(role: u8) -> core::result::Result<usize, DecodeError> {
    match role & !(ROLE_VOTES | ROLE_ROOT_META) {
        ROLE_MINING_ROOT => Ok(k1::LEGACY_IDS_LEN),
        ROLE_CATALOG_MINING_ROOT => Ok(k1::IDS_LEN),
        _ => Err(DecodeError::Invalid),
    }
}

fn skip_root_prefix(r: &mut Reader<'_>) -> core::result::Result<bool, DecodeError> {
    let role: u8 = r.get()?;
    let ids_len = root_ids_len(role)?;
    r.bytes(
        <tee_market_api::Hash as Fixed>::LEN
            + ids_len
            + if role & ROLE_ROOT_META != 0 { 32 } else { 0 },
    )?;
    Ok(role & ROLE_VOTES != 0)
}

/// Roots of earlier builds may end with the separate minter's address and
/// then either its reward queue (with an optional phase byte) or an owed
/// list. Only those exact shapes decode; the tail is dropped when the state
/// is next written, and nothing in it is reissued or paid (B §5: nothing is
/// owed for a refused reward).
fn skip_legacy_tail(r: &mut Reader<'_>) -> core::result::Result<(), DecodeError> {
    if r.peek(4) == Some(b"FACT".as_slice()) {
        r.bytes(4)?;
        let _: tee_market_api::StreamCode = r.get()?;
    }
    if r.peek(4) == Some(b"LOCK".as_slice()) {
        r.bytes(4)?;
        let _: u128 = r.get()?;
    }
    if r.is_empty() {
        return Ok(());
    }
    let _former_minter: Address = r.get()?;
    if r.is_empty() {
        return Ok(());
    }
    let count = usize::from(r.get::<u16>()?);
    if count == 0 {
        let n = usize::from(r.get::<u16>()?);
        if n == 0 {
            return Err(DecodeError::Invalid);
        }
        r.bytes(n * (<Address as Fixed>::LEN + 16))?;
        if !r.is_empty() {
            return Err(DecodeError::Invalid);
        }
    } else {
        r.bytes(count * LEGACY_REWARD_BYTES)?;
        if !matches!(r.bytes(r.remaining())?, [] | [1] | [2]) {
            return Err(DecodeError::Invalid);
        }
    }
    Ok(())
}

pub struct MiningRoot;
impl Contract for MiningRoot {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }
    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let (output, minted) = run(&input);
        if minted > 0 {
            return MessageOutput::failure(MINT_UNAVAILABLE);
        }
        output
    }
}

/// B §5: the root is the NACKL system minter. A reward is minted in the
/// message that computes it and forwarded with it to the Boosts.
#[cfg(feature = "system-mint")]
impl avm_contract_sdk::MintContract for MiningRoot {
    fn process_mint_message(input: MessageInput<'_>) -> (MessageOutput, Vec<CurrencyAmount>) {
        let (output, minted) = run(&input);
        let mints = if minted > 0 {
            vec![CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: minted,
            }]
        } else {
            Vec::new()
        };
        (output, mints)
    }
}

/// The output and the NACKL it mints; nothing is minted unless it succeeds.
fn run(input: &MessageInput<'_>) -> (MessageOutput, u128) {
    let mut minted = 0;
    let output = respond(input, process(input, &mut minted));
    if output.status_code != 0 {
        minted = 0;
    }
    (output, minted)
}

/// Every root event's only topic is the root's own address.
fn reward_event(out: &mut Out, me: Address, r: &RewardConfig) {
    out.event(
        event::ROOT_REWARD,
        &[me],
        &[
            ("calc_reward_num", EventValue::U64(r.calc_reward_num.into())),
            (
                "min_reward_period",
                EventValue::U64(r.min_reward_period.into()),
            ),
            ("network_start", EventValue::U64(r.network_start.into())),
            ("reward_adjustment", EventValue::U128(r.reward_adjustment)),
            (
                "reward_last_time",
                EventValue::U64(r.reward_last_time.into()),
            ),
            ("reward_period", EventValue::U64(r.reward_period.into())),
            ("reward_sum", EventValue::U128(r.reward_sum)),
        ],
    );
}

fn epoch_event(out: &mut Out, me: Address, e: &TapEpoch, created: bool) {
    out.event(
        event::ROOT_EPOCH,
        &[me],
        &[
            ("basic_reward", EventValue::U128(e.basic_reward)),
            ("created", EventValue::U64(created.into())),
            ("epoch", EventValue::U64(e.epoch)),
        ],
    );
}

pub(crate) fn block_time(input: &MessageInput<'_>) -> u32 {
    input.context.block_time
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let d = input.deploy().map_err(|_| status::MALFORMED)?;
    // K1: init `ids`, owner `gosh`; an external deploy is the unused copy.
    let raw = d.init_data();
    let param_len = tee_market_api::RootStart::BYTES;
    let (ids, configured) = if raw.len() == k1::IDS_LEN + 4 + param_len
        && &raw[k1::IDS_LEN..k1::IDS_LEN + 4] == b"REWD"
    {
        (
            &raw[..k1::IDS_LEN],
            Some(
                tee_market_api::RootStart::from_bytes(&raw[k1::IDS_LEN + 4..])
                    .map_err(|_| status::MALFORMED)?,
            ),
        )
    } else {
        (raw, None)
    };
    let mut shared = common::k1::shared(ids, d.owner_id()).ok_or(status::MALFORMED)?;
    if shared.root_account != [0; 32] {
        return Err(status::MALFORMED);
    }
    if configured.is_some() {
        shared.root_account = input.destination.account_id;
    }
    common::deployed_by_dapp_root(input)?;
    // TVM constructor: `_networkStart = _reward_last_time = now`; the multisig
    // sets the real network start and the other inputs with `set_params`.
    let reward = configured.map_or_else(
        || RewardConfig::genesis(block_time(input)),
        |start| start.reward,
    );
    let mut out = Out::new();
    let vote_code = mining_vote_code();
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
        event_name: tee_market_api::event::ROOT_VOTE_FACTORY.into(),
        topics: alloc::vec![addr(input.destination).0.to_vec()],
        fields_binary: common::event_fields(&[(
            "package",
            EventValue::Data(vote_code.package_id.to_vec()),
        )]),
    });
    reward_event(&mut out, addr(input.destination), &reward);
    Ok(out.finish(&State {
        total_locked: configured.map_or(0, |start| start.locked_nackl),
        vote_code,
        shared,
        code_locked: false,
        reward,
        epoch_start: current_epoch(input.context.block_seq_no.into()),
        taps: Vec::new(),
        levels: [0; MAMABOARD_LEVELS],
        votes: vote::Votes {
            gated_from: Some(current_epoch(input.context.block_seq_no.into())),
            ..vote::Votes::default()
        },
    }))
}

pub(crate) fn canonical_boosts(s: &State, sender: Address, key: &[u8; 32]) -> bool {
    let wallet = k1::wallet(&s.shared, key);
    sender == k1::boosts(&s.shared, &wallet)
}

pub(crate) fn current_epoch(seq: u64) -> u64 {
    seq - seq % REWARD_EPOCH_BLOCKS
}

/// `calcbmmvrewardadj` for the mobile-verifier branch. When the minted sum is
/// above the emission schedule (`math::adjustment` returns `None`) the TVM
/// node, built with `overflow-checks`, aborts the call; by the owner's rule
/// (21.11.2026) the AVM root instead sets the adjustment to 0: no NACKL for
/// epochs created with it, and the call proceeds normally.
pub fn reward_adjustment(sum: u128, period: u128, prev: u128, t: u128) -> u128 {
    math::adjustment(sum, period, prev, t).unwrap_or(0)
}

/// TVM `ensureBalance` → `calcRewardAdjustment`. Arithmetic is widened to
/// `u64` (TVM `uint32` would abort the root instead of overflowing); a period
/// that no longer fits `u32` saturates.
pub fn ensure_balance(r: &mut RewardConfig, now: u32) -> bool {
    let due = u64::from(r.reward_last_time) + u64::from(r.min_reward_period) < u64::from(now);
    if !due && r.calc_reward_num != 0 {
        return false;
    }
    let num = u64::from(r.calc_reward_num);
    let period = (u64::from(r.reward_period) * num + u64::from(now))
        .saturating_sub(u64::from(r.reward_last_time))
        / (num + 1);
    r.reward_period = u32::try_from(period).unwrap_or(u32::MAX);
    r.reward_last_time = now;
    r.calc_reward_num = r.calc_reward_num.saturating_add(1);
    r.reward_adjustment = reward_adjustment(
        r.reward_sum,
        r.reward_period.into(),
        r.reward_adjustment,
        now.saturating_sub(r.network_start).into(),
    );
    true
}

fn ensure(s: &mut State, out: &mut Out, input: &MessageInput<'_>) {
    if ensure_balance(&mut s.reward, block_time(input)) {
        reward_event(out, addr(input.destination), &s.reward);
    }
}

/// TVM `_reward_adjustment * MINING_DUR_TAP` in `uint128`, which throws on
/// overflow: the tap that would create the record is refused with `full`.
fn basic_reward(s: &State) -> Result<u128> {
    s.reward
        .reward_adjustment
        .checked_mul(MINING_DUR_TAP)
        .ok_or(status::FULL)
}

/// TVM getTap: at most five records outside the `MinerRewardDelay` window are
/// deleted, only on the first tap of a newer epoch.
fn prune(s: &mut State, out: &mut Out, me: Address) {
    for _ in 0..5 {
        let Some(i) = s
            .taps
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| t.epoch)
            .map(|(i, _)| i)
        else {
            break;
        };
        if s.taps[i].epoch + MINER_REWARD_DELAY >= s.epoch_start {
            break;
        }
        let gone = s.taps.remove(i);
        epoch_event(out, me, &gone, false);
    }
}

fn create(s: &mut State, out: &mut Out, me: Address, epoch: u64) -> Result<usize> {
    if s.taps.len() >= MAX_TAP_EPOCHS {
        return Err(status::FULL);
    }
    let mut b = [0; MAMABOARD_VECTOR_SIZE];
    b.copy_from_slice(&coefficients(&s.levels));
    let e = TapEpoch {
        epoch,
        basic_reward: basic_reward(s)?,
        taps: [0; MAMABOARD_LEVELS],
        coefficients: b,
    };
    epoch_event(out, me, &e, true);
    s.taps.push(e);
    Ok(s.taps.len() - 1)
}

fn root_tap(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let x: TapInput = args(input.message.body())?;
    if !canonical_boosts(s, sender, &x.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    let cur = current_epoch(input.context.block_seq_no.into());
    if x.level as usize >= MAMABOARD_LEVELS
        || x.amount == 0
        || !x.epoch.is_multiple_of(REWARD_EPOCH_BLOCKS)
        || x.epoch > cur
    {
        return Err(status::MALFORMED);
    }
    ensure(s, out, input);
    let me = addr(input.destination);
    // B §5: only work of an accepted Boosts code enters the denominator.
    if !s.votes.accepts(&x.code, x.epoch) {
        outdated(out, input, sender, x.amount, &x.code, x.epoch);
        return Ok(());
    }
    // B §5: only work of a provider eligible for its epoch enters the denominator.
    let legacy = x.provider == [0; 32] && x.epoch < s.votes.gated_from.unwrap_or(0);
    if !legacy && !s.votes.eligible(&x.provider, x.epoch) {
        out.event(
            event::ROOT_INELIGIBLE,
            &[me],
            &[
                ("amount", EventValue::U128(x.amount)),
                ("endpoint", EventValue::Data(x.provider.to_vec())),
                ("epoch", EventValue::U64(x.epoch)),
            ],
        );
        return Ok(());
    }
    if s.epoch_start < cur {
        s.epoch_start = cur;
        prune(s, out, me);
        if !s.taps.iter().any(|e| e.epoch == cur) {
            create(s, out, me, cur)?;
        }
    }
    let i = match s.taps.iter().position(|e| e.epoch == x.epoch) {
        Some(i) => i,
        // A record that the window would prune at once is never created.
        None if x.epoch + MINER_REWARD_DELAY < s.epoch_start => return Err(status::CLOSED),
        None => create(s, out, me, x.epoch)?,
    };
    // TVM `tapData[mbiCur] += tap` is `uint64`: a total above `u64::MAX`
    // (or an amount that does not fit `uint64`) is refused with `full`.
    let t = &mut s.taps[i].taps[x.level as usize];
    *t = u64::try_from(x.amount)
        .ok()
        .and_then(|a| t.checked_add(a))
        .ok_or(status::FULL)?;
    out.event(
        event::ROOT_TAP,
        &[me],
        &[
            ("amount", EventValue::U128(x.amount)),
            ("boosts", EventValue::Address(common::avm(sender))),
            ("epoch", EventValue::U64(x.epoch)),
            ("level", EventValue::U64(x.level.into())),
        ],
    );
    Ok(())
}

fn root_level(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let x: LevelUpdate = args(input.message.body())?;
    if !canonical_boosts(s, sender, &x.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    s.total_locked = s
        .total_locked
        .checked_sub(x.unlocked)
        .and_then(|amount| amount.checked_add(x.imported))
        .ok_or(status::MALFORMED)?;
    let (old, new) = (usize::from(x.old_level), usize::from(x.new_level));
    let before = s.levels;
    if x.join && old != 0 {
        return Err(status::MALFORMED);
    }
    if x.join {
        s.levels[0] = s.levels[0].checked_add(1).ok_or(status::FULL)?;
    }
    if old != new {
        s.levels[old] = s.levels[old].checked_sub(1).ok_or(status::FULL)?;
        s.levels[new] = s.levels[new].checked_add(1).ok_or(status::FULL)?;
    }
    out.event(
        event::ROOT_LEVEL,
        &[addr(input.destination)],
        &[
            ("boosts", EventValue::Address(common::avm(sender))),
            ("join", EventValue::U64(x.join.into())),
            ("new_level", EventValue::U64(new as u64)),
            ("old_level", EventValue::U64(old as u64)),
        ],
    );
    for (level, (&was, &count)) in before.iter().zip(&s.levels).enumerate() {
        if was != count {
            out.event(
                event::ROOT_COUNTS,
                &[addr(input.destination)],
                &[
                    ("count", EventValue::U64(count.unsigned_abs())),
                    ("level", EventValue::U64(level as u64)),
                    ("negative", EventValue::U64((count < 0).into())),
                ],
            );
        }
    }
    Ok(())
}

fn set_boost_public_key(out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    common::from_dapp_root(input)?;
    common::shell_only(input.message.extra())?;
    let key: tee_market_api::PublicKey = args(input.message.body())?;
    if !ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|key| !key.is_weak()) {
        return Err(status::MALFORMED);
    }
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::BOOST_PUBLIC_KEY_EVENT_CLASS,
        event_name: event::ROOT_BOOST_PUBLIC_KEY.into(),
        topics: vec![addr(input.destination).0.to_vec()],
        fields_binary: common::event_fields(&[("public_key", EventValue::Data(key.to_vec()))]),
    });
    Ok(())
}

/// TVM `CALCMINERREWARD` for one portion, with the `compute_rmv`
/// denominator `d` of the epoch computed once per claim (`math::denominator`
/// over the 200 coefficients and the epoch's level totals zero-padded to 200).
/// As in the reference, `rpc` and `tap` are narrowed with `as u64` and the
/// level is clamped to the last coefficient; `None` where the node panics on
/// an `i128` overflow. The result is the reference `rmv as u128`.
pub fn share(rpc: u128, tap: u128, b: &[u64], level: u8, d: i128) -> Option<u128> {
    math::rmv(rpc as u64 as i128, tap as u64 as i128, b, level.into(), d).map(|x| x as u128)
}

/// The epoch's level totals as the TVM `tapData` vector of
/// `MAMABOARD_VECTOR_SIZE` entries.
pub fn tap_vector(taps: &[u64; MAMABOARD_LEVELS]) -> Vec<u64> {
    let mut v = vec![0; MAMABOARD_VECTOR_SIZE];
    v[..MAMABOARD_LEVELS].copy_from_slice(taps);
    v
}

pub fn coefficients(levels: &[i64]) -> Vec<u64> {
    let mut counts = vec![0; MAMABOARD_VECTOR_SIZE];
    for (count, &members) in counts.iter_mut().zip(levels) {
        *count = members.max(0) as u64;
    }
    math::build_bclst(&math::to_umbnlst(&counts))
}

fn root_tap_reward(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<u128> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let r: TapReward = args(input.message.body())?;
    if !canonical_boosts(s, sender, &r.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    if r.portions.iter().any(|p| p.epoch != r.epoch) {
        return Err(status::MALFORMED);
    }
    // B §5: portions recorded by a Boosts code the root no longer accepts
    // (or by mixed codes) earn nothing; the Boosts has already dropped them.
    if !s.votes.accepts(&r.code, r.epoch) {
        let work = r
            .portions
            .iter()
            .fold(0u128, |a, p| a.saturating_add(p.amount));
        outdated(out, input, sender, work, &r.code, r.epoch);
        return Ok(0);
    }
    ensure(s, out, input);
    // TVM `tapReward`: without the epoch's history nothing else happens;
    // Boosts has already deleted the work and expects no answer.
    let Some(e) = s.taps.iter().find(|e| e.epoch == r.epoch).cloned() else {
        return Ok(0);
    };
    // `b` and the tap vector both have `MAMABOARD_VECTOR_SIZE` entries, so
    // the reference's "lists of different length → 0" branch is unreachable.
    // An `i128` overflow anywhere (where the TVM node panics) refuses the whole
    // request with `full`: no payment, no event, no state change.
    // Every claim uses the epoch's original shared population, even after
    // later purchases, resets or withdrawals change the global member counts.
    let b = e.coefficients;
    let d = math::denominator(&b, &tap_vector(&e.taps)).ok_or(status::FULL)?;
    // Per level: (portions, work, sum of per-portion floors).
    let mut per = [(0u64, 0u128, 0u128); MAMABOARD_LEVELS];
    let mut reward = 0u128;
    // Work held from epochs before the gating has a zero id and keeps its
    // reward; other work of a provider not eligible for the epoch earns nothing.
    for p in r.portions.iter().filter(|p| {
        (p.provider == [0; 32] && p.epoch < s.votes.gated_from.unwrap_or(0))
            || s.votes.eligible(&p.provider, p.epoch)
    }) {
        let x = share(e.basic_reward, p.amount, &b, p.level, d).ok_or(status::FULL)?;
        let l = &mut per[usize::from(p.level)];
        l.0 += 1;
        l.1 = l.1.saturating_add(p.amount);
        l.2 = l.2.checked_add(x).ok_or(status::FULL)?;
        reward = reward.checked_add(x).ok_or(status::FULL)?;
    }
    if reward > 0 {
        if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < REPLY_ROUTE {
            return Err(status::NOT_COVERED);
        }
        forward(input, out, sender, reward);
    }
    for (level, (n, work, amount)) in per.iter().enumerate() {
        if *n > 0 {
            out.event(
                event::ROOT_SHARE,
                &[addr(input.destination)],
                &[
                    ("B", EventValue::U64(b[level])),
                    ("D", EventValue::U128(d as u128)),
                    ("amount", EventValue::U128(*amount)),
                    ("basic_reward", EventValue::U128(e.basic_reward)),
                    ("boosts", EventValue::Address(common::avm(sender))),
                    ("epoch", EventValue::U64(r.epoch)),
                    ("level", EventValue::U64(level as u64)),
                    ("portions", EventValue::U64(*n)),
                    ("work", EventValue::U128(*work)),
                ],
            );
        }
    }
    // TVM `_reward_sum += reward` in `uint128` throws on overflow.
    s.total_locked = s.total_locked.checked_add(reward).ok_or(status::FULL)?;
    s.reward.reward_sum = s
        .reward
        .reward_sum
        .checked_add(reward)
        .ok_or(status::FULL)?;
    out.event(
        event::ROOT_PAID,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(reward)),
            ("boosts", EventValue::Address(common::avm(sender))),
            ("epoch", EventValue::U64(r.epoch)),
            ("portions", EventValue::U64(r.portions.len() as u64)),
            ("reward_sum", EventValue::U128(s.reward.reward_sum)),
        ],
    );
    Ok(reward)
}

/// B §5: a Boosts message whose code the root does not accept.
pub(crate) fn outdated(
    out: &mut Out,
    input: &MessageInput<'_>,
    boosts: Address,
    amount: u128,
    code: &[u8; 32],
    epoch: u64,
) {
    out.event(
        event::ROOT_OUTDATED,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("boosts", EventValue::Address(common::avm(boosts))),
            ("code", EventValue::Data(code.to_vec())),
            ("epoch", EventValue::U64(epoch)),
        ],
    );
}

fn set_boosts_codes(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    common::from_dapp_root(input)?;
    let codes: Vec<[u8; 32]> = args(input.message.body())?;
    if codes.is_empty()
        || codes.len() > tee_market_api::MAX_BOOSTS_CODES
        || codes.contains(&[0; 32])
        || codes.contains(&tee_market_api::MIXED_BOOSTS_CODE)
        || (codes.len() == 2 && codes[0] == codes[1])
    {
        return Err(status::MALFORMED);
    }
    // A newly listed code counts from the next epoch and from now, so work
    // refused while it was unlisted is not paid when it is listed.
    let from_epoch = current_epoch(input.context.block_seq_no.into()) + REWARD_EPOCH_BLOCKS;
    let from_time = block_time(input);
    let accepted = codes
        .iter()
        .map(|c| {
            s.votes.boosts_code(c).copied().unwrap_or(vote::BoostsCode {
                code: *c,
                from_epoch,
                from_time,
            })
        })
        .collect();
    out.event(
        event::ROOT_BOOSTS_CODES,
        &[addr(input.destination)],
        &[("codes", EventValue::Data(codes.concat()))],
    );
    s.votes.boosts_codes = accepted;
    Ok(())
}

/// SHELL a message must carry for each plain send the root makes in answer:
/// the full cross-DApp route, even inside one DApp, plus the root's fee, so
/// the system root never pays a reply from its own balance and each call
/// leaves it slightly ahead (owner 2026-12-09). The root asks for no
/// callback on anything it sends, so no callback fee is charged.
pub(crate) const REPLY_ROUTE: u128 = tee_market_api::ROOT_REPLY;

/// A call the root does not answer still leaves `ROOT_FEE` in it.
fn fee(input: &MessageInput<'_>) -> Result<()> {
    common::shell_only(input.message.extra())?;
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < tee_market_api::ROOT_FEE {
        return Err(status::NOT_COVERED);
    }
    Ok(())
}

/// The reward carries only its amount. Boosts credits the attached currency
/// and records the reply fields in its event. B §5: it is sent once, without
/// a callback; a Boosts that refuses it (frozen, unfunded) forfeits it, and
/// the NACKL the runtime returns stays in the root's balance unattributed.
fn forward(input: &MessageInput<'_>, out: &mut Out, to: Address, amount: u128) {
    let reply = NacklReply {
        epoch: 0,
        portions: 0,
    };
    out.send_with_fuel(
        to,
        method::BOOSTS_NACKL,
        vec![CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount,
        }],
        reply.to_body(),
        MINING_FUEL,
    );
    out.event(
        REWARD_FORWARDED,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("boosts", EventValue::Address(common::avm(to))),
        ],
    );
}

fn unchanged_state(input: &MessageInput<'_>) -> StateUpdate {
    match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    }
}

/// The root sends nothing with a callback any more (B §5, owner 2026-12-09:
/// rewards and vote returns go once, and a receiver that refuses forfeits
/// them). A callback still arriving for a message of an earlier build
/// changes nothing; any value it returns stays in the root unattributed.
fn reward_callback(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if !matches!(input.caller, Caller::Internal(_)) {
        return Err(status::MALFORMED);
    }
    Ok(Out::new().finish_update(unchanged_state(input)))
}

/// `avm.code_upgrade`, checked against the state prefix only, so that an
/// upgrade never depends on decoding the rest of the state.
fn code_upgrade(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    let mut r = Reader::new(input.state);
    skip_root_prefix(&mut r).map_err(|_| status::MALFORMED)?;
    if r.get::<bool>().map_err(|_| status::MALFORMED)? {
        return Err(status::UNAUTHORIZED);
    }
    common::from_dapp_root(input)?;
    let body = input.message.body();
    if body.len() != 72 || &body[..4] != b"ACUG" || body[68..] != [0; 4] {
        return Err(status::MALFORMED);
    }
    let target_selected_code_id = body[4..36].try_into().map_err(|_| status::MALFORMED)?;
    let expected_code_hash = body[36..68].try_into().map_err(|_| status::MALFORMED)?;
    if target_selected_code_id == [0; 32]
        || target_selected_code_id == input.selected_code_id
        || expected_code_hash == [0; 32]
    {
        return Err(status::MALFORMED);
    }
    let mut output = Out::new().finish_update(unchanged_state(input));
    let intent = CodeUpgradeIntent {
        target_selected_code_id,
        expected_code_hash,
    };
    output.code_upgrade_intent = Some(intent.clone());
    output.event_intents.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: u64::from_le_bytes(
            tee_market_api::blake3::hash(b"tee.code.selected")[..8]
                .try_into()
                .unwrap(),
        ),
        event_name: "tee.code.selected".into(),
        topics: vec![
            input.destination.dapp_id.to_vec(),
            input.destination.account_id.to_vec(),
        ],
        fields_binary: common::event_fields(&[
            ("code_hash", EventValue::Data(expected_code_hash.to_vec())),
            (
                "selected_code_id",
                EventValue::Data(target_selected_code_id.to_vec()),
            ),
        ]),
    });
    Ok(output)
}

/// K4: only the GOSH multisig can permanently stop code upgrades. A repeated
/// lock is idempotent and emits no second event.
fn lock_code(input: &MessageInput<'_>, state: &mut State, out: &mut Out) -> Result<()> {
    if internal_caller(input, status::UNAUTHORIZED)? != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    common::empty_json(input.message.body())?;
    if !state.code_locked {
        state.code_locked = true;
        out.event(
            "tee.code.locked",
            &[addr(input.destination)],
            &[(
                "selected_code_id",
                EventValue::Data(input.selected_code_id.to_vec()),
            )],
        );
    }
    Ok(())
}

fn process(input: &MessageInput<'_>, minted: &mut u128) -> Result<MessageOutput> {
    if input.message.is_deploy() || input.state.len() > MAX_ACCOUNT_DATA_BYTES {
        return Err(status::MALFORMED);
    }
    if input.message.is_callback() {
        return reward_callback(input);
    }
    let m = input.message.method_id();
    if m == method::CODE_UPGRADE {
        return code_upgrade(input);
    }
    if m == method::RECEIVE {
        common::shell_only(input.message.extra())?;
        common::empty_json(input.message.body())?;
        return Ok(Out::new().finish_update(unchanged_state(input)));
    }
    let mut s = State::from_bytes(input.state).map_err(|_| status::MALFORMED)?;
    if s.votes.gated_from.is_none() {
        // Work of the upgrade's epoch was tapped before it without a provider.
        s.votes.gated_from =
            Some(current_epoch(input.context.block_seq_no.into()) + REWARD_EPOCH_BLOCKS);
    }
    s.votes
        .witness(input.context.block_seq_no.into(), block_time(input));
    let mut out = Out::new();
    match m {
        method::ROOT_VOTE_FUNDS => {
            let sender = internal_caller(input, status::UNAUTHORIZED)?;
            if sender.dapp_id() != input.destination.dapp_id {
                return Err(status::UNAUTHORIZED);
            }
            common::empty_body(input.message.body())?;
        }
        method::LOCK_CODE => {
            common::shell_only(input.message.extra())?;
            lock_code(input, &mut s, &mut out)?;
        }
        method::ROOT_GET_TAP => {
            fee(input)?;
            root_tap(&mut s, &mut out, input)?;
        }
        method::ROOT_LEVEL_TRANSITION => {
            fee(input)?;
            root_level(&mut s, &mut out, input)?;
        }
        method::ROOT_TAP_REWARD => {
            fee(input)?;
            *minted = root_tap_reward(&mut s, &mut out, input)?;
        }
        method::ROOT_SET_PARAMS => {
            common::shell_only(input.message.extra())?;
            common::from_dapp_root(input)?;
            // TVM `setConfig` plus the network start; no recalculation here.
            s.reward = args(input.message.body())?;
            reward_event(&mut out, addr(input.destination), &s.reward);
        }
        method::SET_BOOST_PUBLIC_KEY | method::ROOT_SET_BOOST_PUBLIC_KEY => {
            set_boost_public_key(&mut out, input)?;
        }
        method::ROOT_PROPOSE => {
            let code = s.vote_code;
            vote::propose(&mut s, &mut out, input, &code)?;
        }
        method::ROOT_VOTE_POPULATION => {
            let result = vote::population(&s, input)?;
            let mut output = out.finish(&s);
            output.callback_result_body = result;
            return Ok(output);
        }
        method::ROOT_VOTE_DECIDED => {
            fee(input)?;
            vote::apply_decision(&mut s, &mut out, input)?;
        }
        method::ROOT_IDLE => {
            common::shell_only(input.message.extra())?;
            vote::idle(&mut s, &mut out, input)?;
        }
        method::ROOT_ELIGIBILITY_LIST => {
            common::shell_only(input.message.extra())?;
            vote::eligibility_list(&s, &mut out, input)?;
        }
        method::ROOT_SET_BOOSTS_CODES => {
            common::shell_only(input.message.extra())?;
            set_boosts_codes(&mut s, &mut out, input)?;
        }
        _ => return Err(status::MALFORMED),
    }
    Ok(out.finish(&s))
}
// The SDK arena holds the account data, the message frame and patch output.
#[cfg(all(target_arch = "wasm32", not(feature = "system-mint")))]
avm_contract_sdk::export_message_contract!(MiningRoot, arena_bytes = 4_456_448);
#[cfg(all(target_arch = "wasm32", feature = "system-mint"))]
avm_contract_sdk::export_mint_contract!(MiningRoot, arena_bytes = 4_456_448);
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vote_tests;

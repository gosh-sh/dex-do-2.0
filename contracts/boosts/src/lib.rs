#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::{addr, amount_of, args, empty_body, internal_caller, now, respond, Out, Result};
use tee_market_api::mamaboard::{
    decode_series, series_class, series_of, Series, CERTAIN_LEVEL, CHANCE_ONE, MAX_LEVEL,
    SERIES_EVENT, SERIES_LEVELS,
};
use tee_market_api::status;
use tee_market_api::{
    Address, BoostsCounts, BoostsPaidArgs, Decode, DecodeError, Encode, Idle, IdleCredit,
    LevelUpdate, NacklReply, Reader, Reclaim, TapInput, TapReward, Vote, VoteResult, BOOSTS_ROUTE,
    CALLBACK_FEE, CHOICE_NO, CHOICE_YES, MAX_CLAIM_PORTIONS, MINING_FUEL,
    MINING_VOTE_OPENED_EVENT_CLASS, ROLE_PUBLICATION, ROOT_FEE, ROOT_REPLY, SHELL_CURRENCY_ID,
};

pub use tee_market_api::ROLE_BOOSTS;
pub const NACKL_CURRENCY_ID: u32 = 1;
pub const EPOCH_BLOCKS: u64 = 1_000;
/// Portions one epoch holds; one reward request carries them all.
pub const MAX_EPOCH_PORTIONS: usize = MAX_CLAIM_PORTIONS;
pub use tee_market_api::k1::BOOSTS_SALT as SALT_PREFIX;
pub use tee_market_api::method;
mod migration;
pub mod event {
    pub use tee_market_api::event::{
        BOOSTS_CLAIM as CLAIM, BOOSTS_COUNTERS as COUNTERS, BOOSTS_CREATED as CREATED,
        BOOSTS_CREDITED as CREDITED, BOOSTS_DROPPED as DROPPED, BOOSTS_KEY as KEY,
        BOOSTS_LEVEL as LEVEL, BOOSTS_NACKL as NACKL, BOOSTS_PAID as PAID, BOOSTS_SYNCED as SYNCED,
        BOOSTS_VOTE as VOTE, BOOSTS_VOTE_RETURNED as VOTE_RETURNED, BOOSTS_WITHDRAWN as WITHDRAWN,
    };

    pub const PURCHASE_REPLAYED: &str = "tee.boosts.purchase_replayed";
    pub const ATTEMPT_FAILED: &str = "tee.boosts.attempt_failed";
}

/// `tee.boosts.dropped` reasons: a delivered portion that is not recorded, or
/// a finished epoch whose reward request cannot be sent.
pub mod dropped {
    /// The epoch already holds `MAX_EPOCH_PORTIONS` portions.
    pub const FULL: u64 = 1;
    /// Retired: Boosts keeps only the current and the previous epoch, so
    /// nothing leaves the root's window while it is held.
    pub const STALE: u64 = 2;
    /// The Boosts cannot pay the root route (`get_tap`, or the reward request
    /// and the root's NACKL route it carries).
    pub const NO_ROUTE: u64 = 3;
}

/// One delivered portion: the level at delivery and the SHELL paid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub level: u8,
    pub amount: u128,
    /// G10 provider id; zero for work held from before the provider was carried.
    pub provider: [u8; 32],
}

impl Encode for Work {
    fn encode(&self, out: &mut Vec<u8>) {
        self.level.encode(out);
        self.amount.encode(out);
        self.provider.encode(out);
    }
}

fn decode_work(r: &mut Reader<'_>, provider: bool) -> core::result::Result<Work, DecodeError> {
    let w = Work {
        level: r.get()?,
        amount: r.get()?,
        provider: if provider { r.get()? } else { [0; 32] },
    };
    if w.level > MAX_LEVEL {
        return Err(DecodeError::Invalid);
    }
    Ok(w)
}

/// The portion count's flag of the provider-carrying layout.
const WORK_PROVIDER: u16 = 0x8000;
/// The portion count's flag of an epoch whose recording code follows.
const WORK_CODE: u16 = 0x4000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TryCommit {
    pub hash: [u8; 32],
    pub level: u8,
    pub block: u32,
}

/// The original result of a deterministic Series IV purchase, keyed by the expected level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurchaseReceipt {
    pub before: u8,
    pub balance: u128,
    pub price: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedAttempt {
    pub generation: u32,
    pub receipt: PurchaseReceipt,
    pub reset: u8,
}
impl Encode for TryCommit {
    fn encode(&self, o: &mut Vec<u8>) {
        self.hash.encode(o);
        self.level.encode(o);
        self.block.encode(o)
    }
}
impl Decode for TryCommit {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            hash: r.get()?,
            level: r.get()?,
            block: r.get()?,
        })
    }
}

/// Boosts state. Like the TVM `Miner`, the work is kept only for the current
/// 1000-block epoch (`taps`, TVM `_taps`) and the previous one (`old_taps`,
/// TVM `_oldTaps`), at most `MAX_EPOCH_PORTIONS` each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoostsState {
    pub migration: Option<migration::Migration>,
    pub wallet: Address,
    pub mining_root: Address,
    pub offers: u32,
    pub deals: u32,
    pub since: u64,
    pub accrued: u128,
    pub credited_through: u64,
    pub balance: u128,
    pub level: u8,
    pub locked: u128,
    pub wallet_key: Option<[u8; 32]>,
    /// The level the root counts for this account; `None` until it joined.
    pub root_level: Option<u8>,
    pub commit: Option<TryCommit>,
    /// TVM `_epochStart`.
    pub epoch_start: u64,
    /// TVM `_epochStartOld`.
    pub epoch_start_old: u64,
    pub taps: Vec<Work>,
    pub old_taps: Vec<Work>,
    /// B §5: the `selected_code_id` that recorded each epoch's work,
    /// `MIXED_BOOSTS_CODE` when it changed within the epoch, zero for work
    /// recorded before the code was kept or when there is no work.
    pub taps_code: [u8; 32],
    pub old_taps_code: [u8; 32],
    /// Full K1 address supplied by the wallet when this account is deployed.
    pub catalog: Address,
    pub purchases: Vec<PurchaseReceipt>,
    /// Installation generation, advanced on every withdrawal.
    pub generation: u32,
    pub failure: Option<FailedAttempt>,
    /// NACKL accepted by each proposal contract, grouped by proposal and choice.
    pub votes: Vec<VoteRecord>,
    /// The actual contribution in each vote or reclaim waiting for its answer.
    pub pending_votes: Vec<PendingVote>,
    /// M B10/G6: this execution's own payouts so far, each its attached SHELL
    /// plus its fixed outgoing funding, counted once. Not stored.
    pub paid_out: u128,
}

/// Recognized NACKL committed to one proposal. `free` is a reserved wire
/// field; new commitments are entirely locked and always return to the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteRecord {
    pub id: u64,
    pub proposal: Address,
    pub choice: u8,
    pub locked: u128,
    pub free: u128,
}

impl VoteRecord {
    const BYTES: usize = 8 + 64 + 1 + 16 + 16;

    fn total(&self) -> u128 {
        self.locked + self.free
    }
}

impl Encode for VoteRecord {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.proposal.encode(o);
        self.choice.encode(o);
        self.locked.encode(o);
        self.free.encode(o);
    }
}

impl Decode for VoteRecord {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let v = Self {
            id: r.get()?,
            proposal: r.get()?,
            choice: r.get()?,
            locked: r.get()?,
            free: r.get()?,
        };
        if v.locked
            .checked_add(v.free)
            .is_none_or(|amount| amount == 0)
        {
            return Err(DecodeError::Invalid);
        }
        Ok(v)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingVote {
    /// Native handler id for this outstanding operation (derived from the Wallet LT).
    pub callback_id: u64,
    pub record: VoteRecord,
    pub reclaim: bool,
}

impl Encode for PendingVote {
    fn encode(&self, out: &mut Vec<u8>) {
        self.record.encode(out);
        self.reclaim.encode(out);
        self.callback_id.encode(out);
    }
}

impl Decode for PendingVote {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            record: r.get()?,
            reclaim: r.get()?,
            callback_id: r.get()?,
        })
    }
}

impl BoostsState {
    /// NACKL committed to recorded votes.
    pub fn committed(&self) -> u128 {
        self.votes
            .iter()
            .fold(0u128, |a, r| a.saturating_add(r.total()))
    }

    /// Adds an accepted vote or a refused reclaim to its record.
    fn record(&mut self, v: VoteRecord) -> Result<()> {
        match self
            .votes
            .iter_mut()
            .find(|r| r.id == v.id && r.choice == v.choice)
        {
            Some(r) => {
                if r.proposal != v.proposal {
                    return Err(status::UNAUTHORIZED);
                }
                r.total().checked_add(v.total()).ok_or(status::FULL)?;
                r.locked = r.locked.checked_add(v.locked).ok_or(status::FULL)?;
                r.free = r.free.checked_add(v.free).ok_or(status::FULL)?;
            }
            None => self.votes.push(v),
        }
        Ok(())
    }
}

/// Marks the vote section after `credited_through`; a generation never reaches it.
const VOTING_MARKER: u32 = u32::MAX;

impl BoostsState {
    pub fn accruing(&self) -> bool {
        !self.migration_pending() && self.offers > 0 && self.deals == 0
    }

    fn migration_pending(&self) -> bool {
        self.migration
            .as_ref()
            .is_some_and(migration::Migration::pending)
    }

    pub fn portions(&self) -> usize {
        self.taps.len() + self.old_taps.len()
    }
}

fn encode_taps(taps: &[Work], code: &[u8; 32], out: &mut Vec<u8>) {
    if taps.is_empty() || *code == [0; 32] {
        (taps.len() as u16 | WORK_PROVIDER).encode(out);
    } else {
        (taps.len() as u16 | WORK_PROVIDER | WORK_CODE).encode(out);
        code.encode(out);
    }
    for w in taps {
        w.encode(out);
    }
}

type Taps = (Vec<Work>, [u8; 32]);

fn decode_taps(r: &mut Reader<'_>) -> core::result::Result<Taps, DecodeError> {
    let raw: u16 = r.get()?;
    let n = raw & !(WORK_PROVIDER | WORK_CODE);
    if usize::from(n) > MAX_EPOCH_PORTIONS || (raw & WORK_CODE != 0 && n == 0) {
        return Err(DecodeError::Invalid);
    }
    let code = if raw & WORK_CODE != 0 {
        let code: [u8; 32] = r.get()?;
        if code == [0; 32] {
            return Err(DecodeError::Invalid);
        }
        code
    } else {
        [0; 32]
    };
    let mut taps = Vec::with_capacity(n.into());
    for _ in 0..n {
        taps.push(decode_work(r, raw & WORK_PROVIDER != 0)?);
    }
    Ok((taps, code))
}

impl Encode for BoostsState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.wallet.encode(out);
        self.mining_root.encode(out);
        self.offers.encode(out);
        self.deals.encode(out);
        self.since.encode(out);
        self.accrued.encode(out);
        self.balance.encode(out);
        self.level.encode(out);
        self.locked.encode(out);
        self.wallet_key.encode(out);
        self.root_level.encode(out);
        self.commit.encode(out);
        self.epoch_start.encode(out);
        self.epoch_start_old.encode(out);
        encode_taps(&self.taps, &self.taps_code, out);
        encode_taps(&self.old_taps, &self.old_taps_code, out);
        self.catalog.encode(out);
        (self.purchases.len() as u8).encode(out);
        for purchase in &self.purchases {
            purchase.before.encode(out);
            purchase.balance.encode(out);
            purchase.price.encode(out);
        }
        self.generation.encode(out);
        match &self.failure {
            None => 0u8.encode(out),
            Some(f) => {
                1u8.encode(out);
                f.generation.encode(out);
                f.receipt.before.encode(out);
                f.receipt.balance.encode(out);
                f.receipt.price.encode(out);
                f.reset.encode(out);
            }
        }
        self.credited_through.encode(out);
        if !self.votes.is_empty() || !self.pending_votes.is_empty() {
            VOTING_MARKER.encode(out);
            (self.votes.len() as u16).encode(out);
            for record in &self.votes {
                record.encode(out);
            }
            (self.pending_votes.len() as u16).encode(out);
            let mut pending: Vec<_> = self.pending_votes.iter().collect();
            pending.sort_by_key(|p| p.callback_id);
            for pending in pending {
                pending.encode(out);
            }
        }
        if let Some(migration) = &self.migration {
            migration::MARKER.encode(out);
            migration.encode(out);
        }
    }
}

impl Decode for BoostsState {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let mut codes = ([0u8; 32], [0u8; 32]);
        let mut s = BoostsState {
            migration: None,
            wallet: r.get()?,
            mining_root: r.get()?,
            offers: r.get()?,
            deals: r.get()?,
            since: r.get()?,
            accrued: r.get()?,
            balance: r.get()?,
            level: r.get()?,
            locked: r.get()?,
            wallet_key: r.get()?,
            root_level: r.get()?,
            commit: r.get()?,
            epoch_start: r.get()?,
            epoch_start_old: r.get()?,
            taps: {
                let (t, c) = decode_taps(r)?;
                codes.0 = c;
                t
            },
            old_taps: {
                let (t, c) = decode_taps(r)?;
                codes.1 = c;
                t
            },
            taps_code: [0; 32],
            old_taps_code: [0; 32],
            catalog: r.get()?,
            purchases: Vec::new(),
            generation: 0,
            failure: None,
            credited_through: 0,
            votes: Vec::new(),
            pending_votes: Vec::new(),
            paid_out: 0,
        };
        (s.taps_code, s.old_taps_code) = codes;
        let n: u8 = r.get()?;
        if s.level > MAX_LEVEL || n > MAX_LEVEL - 72 {
            return Err(DecodeError::Invalid);
        }
        for _ in 0..n {
            let before: u8 = r.get()?;
            if !(72..MAX_LEVEL).contains(&before)
                || s.purchases.last().is_some_and(|last| last.before >= before)
            {
                return Err(DecodeError::Invalid);
            }
            s.purchases.push(PurchaseReceipt {
                before,
                balance: r.get()?,
                price: r.get()?,
            });
        }
        s.generation = r.get()?;
        s.failure = match r.get::<u8>()? {
            0 => None,
            1 => {
                let generation: u32 = r.get()?;
                let before: u8 = r.get()?;
                if generation >= s.generation || !(CERTAIN_LEVEL..MAX_LEVEL).contains(&before) {
                    return Err(DecodeError::Invalid);
                }
                let receipt = PurchaseReceipt {
                    before,
                    balance: r.get()?,
                    price: r.get()?,
                };
                let reset: u8 = r.get()?;
                if reset > before {
                    return Err(DecodeError::Invalid);
                }
                Some(FailedAttempt {
                    generation,
                    receipt,
                    reset,
                })
            }
            _ => return Err(DecodeError::Invalid),
        };
        if !r.is_empty() {
            s.credited_through = r.get()?;
        }
        let rest = r.bytes(r.remaining())?;
        let mut r = Reader::new(rest);
        if rest.get(..4) == Some(&VOTING_MARKER.to_le_bytes()[..]) {
            let _: u32 = r.get()?;
            let n: u16 = r.get()?;
            for _ in 0..n {
                let record: VoteRecord = r.get()?;
                if s.votes
                    .iter()
                    .any(|r| r.id == record.id && r.choice == record.choice)
                {
                    return Err(DecodeError::Invalid);
                }
                s.votes.push(record);
            }
            let n: u16 = r.get()?;
            for _ in 0..n {
                let record: VoteRecord = r.get()?;
                let kind: u8 = r.get()?;
                let callback_id = r.get()?;
                match kind {
                    0 | 1 => s.pending_votes.push(PendingVote {
                        record,
                        reclaim: kind == 1,
                        callback_id,
                    }),
                    2 => {} // A native refusal consumed this fixed-size slot.
                    // The reclaim did not execute; custody is still in the child.
                    3 => s.record(record).map_err(|_| DecodeError::Invalid)?,
                    _ => return Err(DecodeError::Invalid),
                }
            }
            if s.votes.is_empty() && n == 0 {
                return Err(DecodeError::Invalid);
            }
        }
        // A pre-upgrade state may end in the retired withdrawal suffix.
        // Read it strictly and discard it; it never creates live payout state.
        if r.remaining() == 36 {
            let generation: u32 = r.get()?;
            let nackl: u128 = r.get()?;
            let shell: u128 = r.get()?;
            if generation != s.generation
                || generation == VOTING_MARKER
                || (nackl == 0 && shell == 0)
            {
                return Err(DecodeError::Invalid);
            }
        }
        if r.peek(migration::MARKER.len()) == Some(migration::MARKER.as_slice()) {
            r.bytes(migration::MARKER.len())?;
            s.migration = Some(r.get()?);
        }
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(s)
    }
}

pub fn epoch_of(seq_no: u64) -> u64 {
    seq_no - seq_no % EPOCH_BLOCKS
}

pub struct Boosts;

impl Contract for Boosts {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    // K1 line 14: an external deploy has no contract as deployer, so it is
    // the unused copy that publishes the code: it keeps nothing.
    let Caller::Internal(deployer) = input.caller else {
        return Ok(Out::new().finish_raw(vec![ROLE_PUBLICATION]));
    };
    let wallet = common::dapp_root(input);
    if addr(deployer) != wallet {
        return Err(status::UNAUTHORIZED);
    }
    let (mining_root, catalog): (Address, Address) =
        Decode::from_bytes(deploy.init_data()).map_err(|_| status::MALFORMED)?;
    let migration = migration::initialize(input, mining_root)?;
    let s = BoostsState {
        migration,
        wallet,
        mining_root,
        catalog,
        offers: 0,
        deals: 0,
        since: 0,
        accrued: 0,
        credited_through: 0,
        balance: 0,
        level: 0,
        locked: 0,
        wallet_key: None,
        root_level: None,
        commit: None,
        // TVM Miner constructor: `_epochStart` is the deploy epoch.
        epoch_start: epoch_of(input.context.block_seq_no.into()),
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
    let mut out = Out::new();
    out.event(
        event::CREATED,
        &[addr(input.destination)],
        &[("wallet", EventValue::Address(common::avm(wallet)))],
    );
    Ok(finish(out, &s))
}

fn finish(out: Out, s: &BoostsState) -> MessageOutput {
    let mut state = vec![ROLE_BOOSTS];
    s.encode(&mut state);
    out.finish_raw(state)
}

/// SHELL still free after this execution's own payouts (M B10/G6).
fn available(input: &MessageInput<'_>, s: &BoostsState) -> u128 {
    amount_of(input.extra, SHELL_CURRENCY_ID).saturating_sub(s.paid_out)
}

/// Adds the seconds since the last change while the account accrues.
/// Every Boosts event's only topic is the Boosts' own address `me`; its
/// wallet is in `tee.boosts.created`.
fn counters(out: &mut Out, me: Address, s: &BoostsState) {
    out.event(
        event::COUNTERS,
        &[me],
        &[
            ("accrued", EventValue::U128(s.accrued)),
            ("accruing", EventValue::U64(s.accruing().into())),
            ("deals", EventValue::U64(s.deals.into())),
            ("offers", EventValue::U64(s.offers.into())),
        ],
    );
}

fn purchase_event(
    out: &mut Out,
    name: &str,
    me: Address,
    before: u8,
    end: u8,
    price: u128,
    balance: u128,
) {
    out.event(
        name,
        &[me],
        &[
            ("balance", EventValue::U128(balance)),
            ("level_after", EventValue::U64(end.into())),
            ("level_before", EventValue::U64(before.into())),
            ("price", EventValue::U128(price)),
            ("root_sent", EventValue::U64(1)),
        ],
    );
}

fn catalog_series(
    read: InternalEventReadRequest,
    events: &[ReadableEvent<'_>],
    catalog: Address,
    series: u8,
) -> Option<Series> {
    let class = series_class(series);
    if read.source != common::avm(catalog) || read.event_class != class {
        return None;
    }
    let newest = events.last()?;
    if newest.event_class != class || newest.event_name != SERIES_EVENT || !newest.topics.is_empty()
    {
        return None;
    }
    let fields = decode_event_fields(newest.fields_binary).ok()?;
    let [EventField {
        name,
        value: EventValue::Data(bytes),
    }] = fields.as_slice()
    else {
        return None;
    };
    if name != "levels" {
        return None;
    }
    decode_series(series, bytes)
}

fn purchase_price(
    input: &MessageInput<'_>,
    catalog: Address,
    before: u8,
    end: u8,
) -> Result<(u128, u32, u8)> {
    let mut reads = input
        .internal_event_reads()
        .map_err(|_| status::NOT_READY)?
        .into_iter();
    let mut total = 0u128;
    let mut last = (CHANCE_ONE, 0);
    for series in series_of(before + 1)..=series_of(end) {
        let (read, events) = reads.next().ok_or(status::NOT_READY)?;
        let terms = catalog_series(read, &events, catalog, series).ok_or(status::NOT_READY)?;
        let first = (series - 1) * SERIES_LEVELS + 1;
        let from = (before + 1).max(first);
        let to = end.min(first + SERIES_LEVELS - 1);
        for &(price, chance, reset) in &terms[usize::from(from - first)..=usize::from(to - first)] {
            total += u128::from(price);
            last = (chance, reset);
        }
    }
    if reads.next().is_some() {
        return Err(status::NOT_READY);
    }
    Ok((total, last.0, last.1))
}

pub fn attempt_succeeds(
    rand: &[u8; 32],
    me: &Address,
    generation: u32,
    before: u8,
    chance: u32,
) -> bool {
    if chance >= CHANCE_ONE {
        return true;
    }
    let mut seed = Vec::with_capacity(32 + 64 + 4 + 1);
    seed.extend_from_slice(rand);
    seed.extend_from_slice(&me.0);
    seed.extend_from_slice(&generation.to_le_bytes());
    seed.push(before);
    let hash = tee_market_api::blake3::hash(&seed);
    let draw = u64::from_le_bytes(hash[..8].try_into().expect("8 bytes")) % u64::from(CHANCE_ONE);
    draw < u64::from(chance)
}

fn buy(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    let b: tee_market_api::BoostsBuyArgs = args(input.message.body())?;
    if s.wallet_key.is_some_and(|key| key != b.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    if let Some(f) = s
        .failure
        .filter(|f| f.generation == b.expected_generation && f.receipt.before == b.expected_level)
    {
        purchase_event(
            out,
            event::PURCHASE_REPLAYED,
            addr(input.destination),
            f.receipt.before,
            f.reset,
            f.receipt.price.into(),
            f.receipt.balance,
        );
        return Ok(());
    }
    if s.generation != b.expected_generation {
        return Err(status::MALFORMED);
    }
    if b.expected_level >= 72 && b.levels != 1 {
        return Err(status::MALFORMED);
    }
    if let Some(receipt) = s.purchases.iter().find(|p| p.before == b.expected_level) {
        // Reproduce the original result, even after later purchases. Do not
        // credit time, deduct again or notify the root for this repeat.
        purchase_event(
            out,
            event::PURCHASE_REPLAYED,
            addr(input.destination),
            receipt.before,
            receipt.before + 1,
            receipt.price.into(),
            receipt.balance,
        );
        return Ok(());
    }
    if s.level != b.expected_level {
        return Err(status::MALFORMED);
    }
    if s.commit.is_some() {
        return Err(status::CLOSED);
    }
    let before = s.level;
    let end = before
        .checked_add(b.levels)
        .filter(|&l| l <= MAX_LEVEL)
        .ok_or(status::MALFORMED)?;
    // Series I–III retain their existing count purchase command. Series IV
    // buys exactly the next part, so a count cannot cross into that series.
    if before < 72 && end > 72 {
        return Err(status::MALFORMED);
    }
    let required = tee_market_api::BOOSTS_BUY_FUNDING;
    // Funding must arrive with this command, even if the account is rich.
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < required
        || available(input, s) < required + keep(s)
    {
        return Err(status::NOT_COVERED);
    }
    let (price, chance, reset) = purchase_price(input, s.catalog, before, end)?;
    if chance == 0 {
        return Err(status::CLOSED);
    }
    let me = addr(input.destination);
    if s.balance < price {
        return Err(status::NOT_COVERED);
    }
    if s.wallet_key.is_none() {
        s.wallet_key = Some(b.wallet_key);
        out.event(
            event::KEY,
            &[me],
            &[("wallet_key", EventValue::Data(b.wallet_key.to_vec()))],
        );
    }
    s.balance -= price;
    let won = attempt_succeeds(&input.context.block_rand, &me, s.generation, before, chance);
    if !won {
        let receipt = PurchaseReceipt {
            before,
            balance: s.balance,
            price: u64::try_from(price).map_err(|_| status::MALFORMED)?,
        };
        s.failure = Some(FailedAttempt {
            generation: s.generation,
            receipt,
            reset,
        });
        s.generation = s.generation.checked_add(1).ok_or(status::FULL)?;
        s.purchases.clear();
        s.level = reset;
        sync(input, out, s, true, 0);
        if s.root_level != Some(reset) {
            return Err(status::NOT_COVERED);
        }
        purchase_event(
            out,
            event::ATTEMPT_FAILED,
            me,
            before,
            reset,
            price,
            s.balance,
        );
        roll(input, out, s);
        return Ok(());
    }
    s.level = end;
    sync(input, out, s, true, 0);
    if s.root_level != Some(end) {
        return Err(status::NOT_COVERED);
    }
    purchase_event(out, event::LEVEL, me, before, end, price, s.balance);
    if before >= 72 {
        s.purchases.push(PurchaseReceipt {
            before,
            balance: s.balance,
            price: u64::try_from(price).map_err(|_| status::MALFORMED)?,
        });
    }
    roll(input, out, s);
    Ok(())
}

/// Tells the root the level it counts for this account, once per change and
/// in one message however many levels changed. Without the wallet key or the
/// route it waits for a later call; nothing is lost, because the next sync
/// moves the root's count from the level it last sent.
fn sync(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState, force: bool, unlocked: u128) {
    sync_level(input, out, s, force, unlocked, 0);
}

fn sync_level(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    force: bool,
    unlocked: u128,
    imported: u128,
) {
    let Some(wallet_key) = s.wallet_key else {
        return;
    };
    if (!force && s.root_level == Some(s.level))
        || available(input, s) < keep(s) + BOOSTS_ROUTE + ROOT_FEE
    {
        return;
    }
    let join = s.root_level.is_none();
    out.send_with_fuel(
        s.mining_root,
        method::ROOT_LEVEL_TRANSITION,
        common::shell(ROOT_FEE),
        LevelUpdate {
            unlocked,
            wallet_key,
            join,
            old_level: s.root_level.unwrap_or(0),
            new_level: s.level,
            imported,
        }
        .to_body(),
        MINING_FUEL,
    );
    s.paid_out += ROOT_FEE + BOOSTS_ROUTE;
    s.root_level = Some(s.level);
    out.event(
        event::SYNCED,
        &[addr(input.destination)],
        &[
            ("join", EventValue::U64(join.into())),
            ("level", EventValue::U64(s.level.into())),
        ],
    );
}

fn dropped_event(out: &mut Out, me: Address, reason: u64, epoch: u64, n: u64, amount: u128) {
    out.event(
        event::DROPPED,
        &[me],
        &[
            ("amount", EventValue::U128(amount)),
            ("epoch", EventValue::U64(epoch)),
            ("portions", EventValue::U64(n)),
            ("reason", EventValue::U64(reason)),
        ],
    );
}

fn work_sum(taps: &[Work]) -> u128 {
    taps.iter().fold(0u128, |a, w| a.saturating_add(w.amount))
}

/// TVM `_processOldEpochRewards` / `_sendTapReward` + `_clearOldTaps`: once
/// the previous epoch is finished, its portions go to the root in one reward
/// request and are deleted at once. There is no reply to wait for: the root
/// pays NACKL if it still holds the epoch's history and does nothing
/// otherwise, so a request is sent exactly once per epoch.
fn send_old(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState, cur: u64) {
    if s.epoch_start_old.saturating_add(EPOCH_BLOCKS) >= cur || s.old_taps.is_empty() {
        return;
    }
    let taps = core::mem::take(&mut s.old_taps);
    let code = core::mem::take(&mut s.old_taps_code);
    let epoch = s.epoch_start_old;
    let n = taps.len() as u64;
    let amount = work_sum(&taps);
    // Our route and callback plus the root's route, which the claim carries.
    let route = BOOSTS_ROUTE;
    let (Some(wallet_key), true) = (
        s.wallet_key,
        available(input, s) >= route + CALLBACK_FEE + ROOT_REPLY,
    ) else {
        dropped_event(
            out,
            addr(input.destination),
            dropped::NO_ROUTE,
            epoch,
            n,
            amount,
        );
        return;
    };
    out.send_with_callback(
        s.mining_root,
        method::ROOT_TAP_REWARD,
        common::shell(ROOT_REPLY),
        TapReward {
            epoch,
            wallet_key,
            portions: taps
                .iter()
                .map(|w| tee_market_api::Tap {
                    epoch,
                    level: w.level,
                    amount: w.amount,
                    provider: w.provider,
                })
                .collect(),
            code,
        }
        .to_body(),
        MINING_FUEL,
    );
    s.paid_out += ROOT_REPLY + BOOSTS_ROUTE + CALLBACK_FEE;
    out.event(
        event::CLAIM,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("epoch", EventValue::U64(epoch)),
            ("portions", EventValue::U64(n)),
        ],
    );
}

/// TVM `getReward`/`acceptTap` prologue: request the finished previous
/// epoch's reward, and on the first action of a new epoch shift the current
/// work into the previous slot (TVM `_updateEpoch`), requesting it at once
/// when that epoch is finished too. Runs on every authenticated action, so no
/// owner call is needed.
fn roll(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) {
    let cur = epoch_of(input.context.block_seq_no.into());
    send_old(input, out, s, cur);
    if s.epoch_start < cur {
        // `send_old` emptied any finished previous epoch, and the previous
        // epoch is always older than the current one, so nothing is lost.
        s.old_taps = core::mem::take(&mut s.taps);
        s.old_taps_code = core::mem::take(&mut s.taps_code);
        s.epoch_start_old = s.epoch_start;
        s.epoch_start = cur;
        send_old(input, out, s, cur);
    }
}

/// `boosts.paid` from its own wallet: one small epoch's paid work of a deal's
/// stream. The wallet authenticated the stream by its K1 address and paid
/// this Boosts' rent before forwarding it (owner decision of 23.11.2026), so
/// the Boosts trusts the body and checks only that its wallet sent it.
fn paid(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    let p: BoostsPaidArgs = args(input.message.body())?;
    let key = p.wallet_key;
    let t = p.totals;
    if t.amount == 0 || t.paid_n == 0 {
        return Err(status::MALFORMED);
    }
    roll(input, out, s);
    if s.wallet_key.is_none() {
        s.wallet_key = Some(key);
        out.event(
            event::KEY,
            &[addr(input.destination)],
            &[("wallet_key", EventValue::Data(key.to_vec()))],
        );
    }
    // A tap can create the Root's immutable epoch coefficient snapshot.
    // Count this account before that tap; admission below uses the balance
    // after this actual transition, preserving all previously funded claims.
    sync(input, out, s, false, 0);
    let epoch = s.epoch_start;
    // Existing work keeps its funding. This delivery creates one new claim
    // only when it is the first accepted portion of the current epoch.
    let new_claim = if s.taps.is_empty() {
        BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY
    } else {
        0
    };
    let required = keep(s) + BOOSTS_ROUTE + ROOT_FEE + new_claim;
    let reason = if s.taps.len() >= MAX_EPOCH_PORTIONS {
        Some(dropped::FULL)
    } else if available(input, s) < required {
        Some(dropped::NO_ROUTE)
    } else {
        None
    };
    if let Some(reason) = reason {
        // The payment itself stays with the seller; only its NACKL share is lost.
        dropped_event(out, addr(input.destination), reason, epoch, 1, t.amount);
        return Ok(());
    }
    // B §5: the epoch's work is accepted only if one code recorded all of it.
    let code = input.selected_code_id;
    if s.taps.is_empty() {
        s.taps_code = code;
    } else if s.taps_code != code {
        s.taps_code = tee_market_api::MIXED_BOOSTS_CODE;
    }
    s.taps.push(Work {
        level: s.level,
        amount: t.amount,
        provider: p.provider_id,
    });
    // TVM Miner.acceptTap → getTap: each delivery is one immediate tap.
    out.send_with_fuel(
        s.mining_root,
        method::ROOT_GET_TAP,
        common::shell(ROOT_FEE),
        TapInput {
            amount: t.amount,
            epoch,
            level: s.level,
            wallet_key: key,
            provider: p.provider_id,
            code,
        }
        .to_body(),
        MINING_FUEL,
    );
    s.paid_out += ROOT_FEE + BOOSTS_ROUTE;
    out.event(
        event::PAID,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(t.amount)),
            ("cached", EventValue::U64(t.cached)),
            ("commission", EventValue::U128(t.commission)),
            ("input", EventValue::U64(t.input)),
            ("mining_epoch", EventValue::U64(t.epoch.into())),
            ("model_hash", EventValue::Data(p.model_hash.to_vec())),
            ("output", EventValue::U64(t.output)),
            ("paid_n", EventValue::U64(t.paid_n.into())),
            ("refused_n", EventValue::U64(t.refused_n.into())),
            ("stream", EventValue::Address(common::avm(p.stream))),
        ],
    );
    Ok(())
}

fn nackl(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    if input
        .message
        .extra()
        .iter()
        .any(|c| c.currency_id != NACKL_CURRENCY_ID)
    {
        return Err(status::MALFORMED);
    }
    let r: NacklReply = args(input.message.body())?;
    let amount = amount_of(input.message.extra(), NACKL_CURRENCY_ID);
    s.locked = s.locked.checked_add(amount).ok_or(status::MALFORMED)?;
    out.event(
        event::NACKL,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("epoch", EventValue::U64(r.epoch)),
            ("locked", EventValue::U128(s.locked)),
            ("portions", EventValue::U64(r.portions.into())),
        ],
    );
    Ok(())
}

/// SHELL a vote or reclaim attaches for its proposal's answer.
const REPLY_ROUTE: u128 = ROOT_REPLY;

/// Funding already supplied for one reward request per nonempty stored epoch:
/// the request route, its native callback and the root's reward answer.
fn keep(s: &BoostsState) -> u128 {
    let claims = u128::from(!s.taps.is_empty()) + u128::from(!s.old_taps.is_empty());
    claims * (BOOSTS_ROUTE + CALLBACK_FEE + ROOT_REPLY)
}

/// The wallet declares the root's authorization ring and the proposed child's
/// Init ring. The native read keeps custody out of uninitialized accounts.
fn check_proposal(
    input: &MessageInput<'_>,
    root: Address,
    id: u64,
    proposal: Address,
    require_open: bool,
) -> Result<()> {
    if proposal.dapp_id() != root.dapp_id() {
        return Err(status::UNAUTHORIZED);
    }
    let reads = input
        .internal_event_reads()
        .map_err(|_| status::NOT_READY)?;
    let fields = |source: Address, class: u64, name: &str| {
        let (_, events) = reads
            .iter()
            .find(|(r, _)| r.source == common::avm(source) && r.event_class == class)
            .ok_or(status::NOT_READY)?;
        let event = events.last().ok_or(status::NOT_READY)?;
        if event.event_class != class
            || event.event_name != name
            || event.topics != [source.0.as_slice()]
        {
            return Err(status::UNAUTHORIZED);
        }
        decode_event_fields(event.fields_binary).map_err(|_| status::MALFORMED)
    };
    let factory = fields(
        root,
        tee_market_api::ROOT_VOTE_FACTORY_CLASS,
        tee_market_api::event::ROOT_VOTE_FACTORY,
    )?;
    let [EventField {
        name,
        value: EventValue::Data(package),
    }] = factory.as_slice()
    else {
        return Err(status::MALFORMED);
    };
    if name != "package" || package.len() != 32 {
        return Err(status::MALFORMED);
    }
    let package: [u8; 32] = package
        .as_slice()
        .try_into()
        .map_err(|_| status::MALFORMED)?;
    let opened = fields(
        proposal,
        MINING_VOTE_OPENED_EVENT_CLASS,
        tee_market_api::event::MINING_VOTE_OPENED,
    )?;
    let [EventField {
        name: close_name,
        value: EventValue::U64(closes_at),
    }, EventField {
        name: id_name,
        value: EventValue::U64(opened_id),
    }, EventField {
        name: hash_name,
        value: EventValue::Data(init_hash),
    }] = opened.as_slice()
    else {
        return Err(status::MALFORMED);
    };
    if close_name != "closes_at"
        || id_name != "id"
        || hash_name != "init_hash"
        || *opened_id != id
        || init_hash.len() != 32
    {
        return Err(status::UNAUTHORIZED);
    }
    let hash: [u8; 32] = init_hash
        .as_slice()
        .try_into()
        .map_err(|_| status::MALFORMED)?;
    if tee_market_api::k1::account_id_from_init_hash(
        &package,
        &root.account_id(),
        &id.to_le_bytes(),
        &hash,
    ) != proposal.account_id()
    {
        return Err(status::UNAUTHORIZED);
    }
    if require_open && *closes_at <= input.context.block_time.into() {
        return Err(status::NOT_READY);
    }
    Ok(())
}

/// Send recognized locked NACKL to the canonical proposal.
fn vote(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    let tee_market_api::BoostsVote {
        id,
        proposal,
        choice,
        amount,
        wallet_key,
    } = args(input.message.body())?;
    if s.wallet_key.is_some_and(|k| k != wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    if !matches!(choice, CHOICE_YES | CHOICE_NO)
        || input
            .message
            .extra()
            .iter()
            .any(|c| !matches!(c.currency_id, NACKL_CURRENCY_ID | SHELL_CURRENCY_ID))
    {
        return Err(status::MALFORMED);
    }
    common::shell_only(input.message.extra())?;
    if amount < tee_market_api::MIN_BALLOT || amount > s.locked {
        return Err(status::MALFORMED);
    }
    check_proposal(input, s.mining_root, id, proposal, true)?;
    // Native account funds pay the accrued storage of retained vote records.
    if !s.votes.iter().any(|r| r.id == id && r.choice == choice)
        && s.votes.len() >= usize::from(u16::MAX)
    {
        return Err(status::FULL);
    }
    let route = BOOSTS_ROUTE;
    if available(input, s) < route + REPLY_ROUTE + CALLBACK_FEE + keep(s) {
        return Err(status::NOT_COVERED);
    }
    s.locked -= amount;
    let record = VoteRecord {
        id,
        proposal,
        choice,
        locked: amount,
        free: 0,
    };
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(status::UNAUTHORIZED);
    };
    if message.created_lt == 0
        || s.pending_votes
            .iter()
            .any(|p| p.callback_id == message.created_lt)
    {
        return Err(status::MALFORMED);
    }
    s.pending_votes.push(PendingVote {
        callback_id: message.created_lt,
        record,
        reclaim: false,
    });
    out.send_with_handler(
        proposal,
        method::MINING_VOTE_VOTE,
        vec![
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount,
            },
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: REPLY_ROUTE,
            },
        ],
        Vote {
            id,
            choice,
            wallet_key,
            locked: amount,
        }
        .to_body(),
        MINING_FUEL,
        message.created_lt,
    );
    s.paid_out += REPLY_ROUTE + BOOSTS_ROUTE + CALLBACK_FEE;
    Ok(())
}

/// Reclaim from the authenticated child recorded with the actual commitment.
/// The child may already have sent its final result to the root.
fn vote_reclaim(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    let tee_market_api::BoostsVoteReclaim { id, wallet_key } = args(input.message.body())?;
    if s.wallet_key.is_some_and(|k| k != wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    if s.pending_votes.iter().any(|pending| pending.reclaim) {
        return Err(status::NOT_READY);
    }
    let n = s.votes.iter().filter(|r| r.id == id).count() as u128;
    if n == 0 {
        return Err(status::MALFORMED);
    }
    let route = BOOSTS_ROUTE;
    if available(input, s) < n * (route + REPLY_ROUTE + CALLBACK_FEE) + keep(s) {
        return Err(status::NOT_COVERED);
    }
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(status::UNAUTHORIZED);
    };
    if message.created_lt == 0 {
        return Err(status::MALFORMED);
    }
    let (asked, kept): (Vec<_>, Vec<_>) = s.votes.iter().copied().partition(|r| r.id == id);
    // Keep the existing wire format and one bounded pending array. A reclaim
    // may contain both choices. Distinguish their outstanding native outcomes.
    if s.pending_votes.len().saturating_add(asked.len()) > usize::from(u16::MAX) {
        return Err(status::FULL);
    }
    s.votes = kept;
    let mut handler = message.created_lt;
    for record in asked {
        while handler == method::ROOT_TAP_REWARD
            || s.pending_votes.iter().any(|p| p.callback_id == handler)
        {
            handler = handler.checked_add(1).ok_or(status::FULL)?;
        }
        s.pending_votes.push(PendingVote {
            callback_id: handler,
            record,
            reclaim: true,
        });
        out.send_with_handler(
            record.proposal,
            method::MINING_VOTE_RECLAIM,
            common::shell(REPLY_ROUTE),
            Reclaim {
                id,
                wallet_key,
                choice: record.choice,
                locked: record.locked,
                amount: record.total(),
            }
            .to_body(),
            MINING_FUEL,
            handler,
        );
        s.paid_out += REPLY_ROUTE + BOOSTS_ROUTE + CALLBACK_FEE;
    }
    Ok(())
}

/// Settle the actual commitment using the child's authenticated sender,
/// independent of the current proposal list. The AVM delivers each reply once.
fn vote_result(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    sender: Address,
    reclaim: bool,
) -> Result<()> {
    let extra = input.message.extra();
    if extra
        .iter()
        .any(|c| !matches!(c.currency_id, NACKL_CURRENCY_ID | SHELL_CURRENCY_ID))
    {
        return Err(status::MALFORMED);
    }
    let v: VoteResult = args(input.message.body())?;
    let back = reclaim == v.accepted;
    if amount_of(extra, NACKL_CURRENCY_ID) != if back { v.amount } else { 0 } {
        return Err(status::MALFORMED);
    }

    let index = s
        .pending_votes
        .iter()
        .position(|p| {
            p.reclaim == reclaim
                && p.record.proposal == sender
                && p.record.id == v.id
                && p.record.choice == v.choice
                && p.record.locked == v.locked
                && p.record.total() == v.amount
        })
        .ok_or(status::UNAUTHORIZED)?;
    let record = s.pending_votes.remove(index).record;
    if back {
        give_back(out, s, record)?;
        vote_event(
            out,
            addr(input.destination),
            event::VOTE_RETURNED,
            record.id,
            v.amount,
            s.committed(),
        );
    } else {
        s.record(record)?;
        if !reclaim {
            vote_event(
                out,
                addr(input.destination),
                event::VOTE,
                record.id,
                v.amount,
                s.committed(),
            );
        }
    }
    Ok(())
}

/// Returned vote custody is locked again; no automatic Wallet payment.
fn give_back(_out: &mut Out, s: &mut BoostsState, r: VoteRecord) -> Result<()> {
    s.locked = s.locked.checked_add(r.total()).ok_or(status::FULL)?;
    Ok(())
}

fn vote_event(out: &mut Out, me: Address, name: &str, id: u64, amount: u128, voting: u128) {
    out.event(
        name,
        &[me],
        &[
            ("amount", EventValue::U128(amount)),
            ("committed", EventValue::U128(voting)),
            ("id", EventValue::U64(id)),
        ],
    );
}

/// The idle watermark: seconds of `[earned_from, earned_to)` not yet credited
/// and not in the future.
fn credit(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState, c: IdleCredit) {
    let to = c.earned_to.min(now(input));
    let from = c.earned_from.max(s.credited_through);
    if to > from {
        s.balance = s.balance.saturating_add(u128::from(to - from));
        s.credited_through = to;
        out.event(
            event::CREDITED,
            &[addr(input.destination)],
            &[
                ("balance", EventValue::U128(s.balance)),
                ("seconds", EventValue::U128(u128::from(to - from))),
            ],
        );
    }
}

fn withdraw(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    let key: [u8; 32] = args(input.message.body())?;
    if s.wallet_key.is_some_and(|known| known != key) {
        return Err(status::UNAUTHORIZED);
    }
    s.wallet_key = Some(key);
    let recognized = s.locked;
    let amount = if s.migration.is_some() {
        amount_of(input.extra, NACKL_CURRENCY_ID)
    } else {
        recognized
    };
    if amount < recognized {
        return Err(status::MALFORMED);
    }
    // A real reset must reach the root without spending recorded work's claims.
    let transition = if s.locked > 0 || (s.wallet_key.is_some() && s.root_level != Some(0)) {
        BOOSTS_ROUTE + ROOT_FEE
    } else {
        0
    };
    // A positive withdrawal emits a second native message to the wallet.
    // Do not spend the SHELL reserved for recorded claims on its route.
    let payout = if amount > 0 { BOOSTS_ROUTE } else { 0 };
    if available(input, s) < keep(s) + transition + payout {
        return Err(status::NOT_COVERED);
    }
    s.generation = s
        .generation
        .checked_add(1)
        .filter(|g| *g != VOTING_MARKER)
        .ok_or(status::FULL)?;
    let before = s.level;
    s.locked = 0;
    s.level = 0;
    // Receipts belong only to the generation that produced them.
    s.purchases.clear();
    s.failure = None;
    s.commit = None;
    sync(input, out, s, recognized > 0, recognized);
    // SHELL stays in Boosts for its actual native operations and recorded work.
    // Withdrawal returns only the unlocked NACKL owned by this wallet.
    if amount > 0 {
        out.send_with_fuel(
            s.wallet,
            method::RECEIVE,
            vec![CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount,
            }],
            tee_market_api::RECEIVE_BODY.to_vec(),
            MINING_FUEL,
        );
        s.paid_out += BOOSTS_ROUTE;
    }
    out.event(
        event::WITHDRAWN,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("level_before", EventValue::U64(before.into())),
            ("shell", EventValue::U128(0)),
        ],
    );
    Ok(())
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    if input.message.is_callback() {
        return claim_callback(input);
    }
    let (&role, rest) = input.state.split_first().ok_or(status::MALFORMED)?;
    if role != ROLE_BOOSTS {
        return Err(status::MALFORMED);
    }
    let mut s = BoostsState::from_bytes(rest).map_err(|_| status::MALFORMED)?;
    let mut out = Out::new();
    let m = input.message.method_id();
    let body = input.message.body();
    if m == method::RECEIVE {
        common::shell_only(input.message.extra())?;
        common::empty_json(body)?;
        return Ok(finish(out, &s));
    }
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    if matches!(
        m,
        method::BOOSTS_MIGRATION_CHECK_KEY
            | method::BOOSTS_MIGRATION_SET
            | method::BOOSTS_MIGRATION_FUND
            | method::BOOSTS_MIGRATION_CANCEL
    ) {
        migration::apply(input, &mut out, &mut s, sender)?;
        return Ok(finish(out, &s));
    }
    if s.migration_pending() && !matches!(m, method::BOOSTS_COUNTS | method::CODE_UPGRADE) {
        return Err(status::NOT_READY);
    }
    if m == method::BOOSTS_INITIAL_VOTE {
        common::shell_only(input.message.extra())?;
        let seeded: tee_market_api::InitialVote = args(body)?;
        let initial = seeded.vote;
        check_proposal(input, s.mining_root, initial.id, initial.proposal, false)?;
        if sender != initial.proposal
            || initial.amount == 0
            || s.wallet_key.is_some_and(|key| key != initial.wallet_key)
            || !matches!(initial.choice, CHOICE_YES | CHOICE_NO)
        {
            return Err(status::UNAUTHORIZED);
        }
        let pending = s
            .pending_votes
            .iter()
            .position(|p| {
                p.callback_id == seeded.request_id
                    && p.record.id == 0
                    && p.record.proposal == s.mining_root
                    && p.record.choice == initial.choice
                    && p.record.locked == initial.amount
                    && !p.reclaim
            })
            .ok_or(status::UNAUTHORIZED)?;
        s.pending_votes.remove(pending);
        s.wallet_key = Some(initial.wallet_key);
        s.record(VoteRecord {
            id: initial.id,
            proposal: sender,
            choice: initial.choice,
            locked: initial.amount,
            free: 0,
        })?;
        vote_event(
            &mut out,
            addr(input.destination),
            event::VOTE,
            initial.id,
            initial.amount,
            s.committed(),
        );
        return Ok(finish(out, &s));
    }
    if m == method::BOOSTS_NACKL {
        if sender != s.mining_root {
            return Err(status::UNAUTHORIZED);
        }
        nackl(input, &mut out, &mut s)?;
        roll(input, &mut out, &mut s);
        return Ok(finish(out, &s));
    }
    if m == method::BOOSTS_VOTE_RESULT || m == method::BOOSTS_RECLAIM_RESULT {
        vote_result(
            input,
            &mut out,
            &mut s,
            sender,
            m == method::BOOSTS_RECLAIM_RESULT,
        )?;
        return Ok(finish(out, &s));
    }
    if m == method::BOOSTS_VOTE {
        if sender != s.wallet {
            return Err(status::UNAUTHORIZED);
        }
        roll(input, &mut out, &mut s);
        vote(input, &mut out, &mut s)?;
        sync(input, &mut out, &mut s, false, 0);
        return Ok(finish(out, &s));
    }
    common::shell_only(input.message.extra())?;
    if m == method::BOOSTS_IDLE_CREDIT {
        if sender != s.mining_root {
            return Err(status::UNAUTHORIZED);
        }
        let c: IdleCredit = args(body)?;
        roll(input, &mut out, &mut s);
        credit(input, &mut out, &mut s, c);
        return Ok(finish(out, &s));
    }
    if sender != s.wallet {
        return Err(status::UNAUTHORIZED);
    }
    // K4: the native upgrade only from its own K1 wallet; the state is kept.
    if m == method::CODE_UPGRADE {
        let intent = common::code_upgrade_intent(input)?;
        let mut output = finish(out, &s);
        output.code_upgrade_intent = Some(intent);
        return Ok(output);
    }
    if m == method::BOOSTS_PROPOSE {
        open_proposal(input, &mut out, &mut s)?;
        return Ok(finish(out, &s));
    }
    if m == method::BOOSTS_BUY {
        buy(input, &mut out, &mut s)?;
        return Ok(finish(out, &s));
    }
    if m == method::BOOSTS_PAID {
        paid(input, &mut out, &mut s)?;
        return Ok(finish(out, &s));
    }
    let now = now(input);
    roll(input, &mut out, &mut s);
    match m {
        // The wallet's absolute counts (review of 24.11.2026): a signal the
        // runtime did not run is repaired by the next one the Boosts runs.
        method::BOOSTS_COUNTS => {
            let c: BoostsCounts = args(body)?;
            s.offers = c.offers;
            s.deals = c.deals;
            // B §5: idle seconds are credited only as the root clips them.
            let route = BOOSTS_ROUTE;
            if !s.migration_pending()
                && c.endpoint != [0; 32]
                && c.earned_to.min(now) > c.earned_from.max(s.credited_through)
                && available(input, &s) >= route + ROOT_REPLY + keep(&s)
            {
                out.send_with_fuel(
                    s.mining_root,
                    method::ROOT_IDLE,
                    common::shell(ROOT_REPLY),
                    Idle {
                        wallet_key: c.wallet_key,
                        endpoint: c.endpoint,
                        earned_from: c.earned_from,
                        earned_to: c.earned_to,
                        code: input.selected_code_id,
                    }
                    .to_body(),
                    MINING_FUEL,
                );
                s.paid_out += ROOT_REPLY + BOOSTS_ROUTE;
            }
            let me = addr(input.destination);
            counters(&mut out, me, &s);
        }
        // TVM `getReward`: only the epoch roll below; harmless at any time.
        method::BOOSTS_GET_REWARD => {
            empty_body(body)?;
        }
        method::BOOSTS_TRY_COMMIT => {
            let _: ([u8; 32], u8) = args(body)?;
            return Err(status::NOT_READY);
        }
        method::BOOSTS_TRY_REVEAL => {
            let _: [u8; 32] = args(body)?;
            return Err(status::NOT_READY);
        }
        method::BOOSTS_WITHDRAW => withdraw(input, &mut out, &mut s)?,
        method::BOOSTS_VOTE_RECLAIM => vote_reclaim(input, &mut out, &mut s)?,
        _ => return Err(status::MALFORMED),
    }
    if !s.migration_pending() {
        sync(input, &mut out, &mut s, false, 0);
    }
    Ok(finish(out, &s))
}

fn claim_callback(input: &MessageInput<'_>) -> Result<MessageOutput> {
    let mut state = Reader::new(input.state);
    if state.get::<u8>() != Ok(ROLE_BOOSTS) {
        return Err(status::MALFORMED);
    }
    let _: Address = state.get().map_err(|_| status::MALFORMED)?;
    let mining_root = state.get().map_err(|_| status::MALFORMED)?;
    let (CanonicalMessage::Internal(message), Caller::Internal(from)) =
        (input.message, input.caller)
    else {
        return Err(status::MALFORMED);
    };
    if message.source != from {
        return Err(status::UNAUTHORIZED);
    }
    if let Some(header) = message.callback.filter(|h| {
        h.status_code != 0 && h.cause_address == input.destination && message.body.is_empty()
    }) {
        // A claim callback has no vote custody to restore, even if its
        // origin is invalid. The event below checks the actual Root peer.
        let reward_callback = message.method_id == method::ROOT_TAP_REWARD
            && amount_of(message.extra, NACKL_CURRENCY_ID) == 0;
        if !reward_callback {
            return vote_refund_callback(input, message, addr(from), header);
        }
    }
    let mut out = Out::new();
    if let Some(header) = message.callback.filter(|h| {
        addr(from) == mining_root
            && h.cause_address == input.destination
            && h.status_code != 0
            && message.method_id == method::ROOT_TAP_REWARD
            && message.body.is_empty()
    }) {
        out.event(
            tee_market_api::event::CALL_FAILED,
            &[addr(input.destination)],
            &[
                ("nonce", EventValue::U64(message.method_id)),
                ("status", EventValue::U64(header.status_code.into())),
                ("to", EventValue::Address(from)),
            ],
        );
    }
    let update = match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    };
    Ok(out.finish_update(update))
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(Boosts, arena_bytes = 1_048_576);

#[cfg(test)]
mod migration_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vote_tests;

const PENDING_VOTE_BYTES: usize = VoteRecord::BYTES + 1 + 8;

/// Locate a fixed-size pending array without decoding or copying the account.
/// Callback cost depends on log(requests), never on the 4 MiB state size.
fn pending_array(raw: &[u8]) -> Result<(usize, usize)> {
    let mut r = Reader::new(raw);
    if r.get::<u8>().map_err(|_| status::MALFORMED)? != ROLE_BOOSTS {
        return Err(status::MALFORMED);
    }
    let parse = (|| -> core::result::Result<(usize, usize), DecodeError> {
        r.bytes(2 * 64 + 4 + 4 + 8 + 16 + 16 + 1 + 16)?;
        let _: Option<[u8; 32]> = r.get()?;
        let _: Option<u8> = r.get()?;
        let _: Option<TryCommit> = r.get()?;
        r.bytes(16)?;
        for _ in 0..2 {
            let count: u16 = r.get()?;
            if count & WORK_CODE != 0 {
                r.bytes(32)?;
            }
            let bytes = if count & WORK_PROVIDER != 0 { 49 } else { 17 };
            r.bytes(usize::from(count & !(WORK_PROVIDER | WORK_CODE)) * bytes)?;
        }
        r.bytes(64)?;
        let receipts: u8 = r.get()?;
        r.bytes(usize::from(receipts) * 25)?;
        r.bytes(4)?;
        match r.get::<u8>()? {
            0 => {}
            1 => {
                r.bytes(30)?;
            }
            _ => return Err(DecodeError::Invalid),
        };
        r.bytes(8)?;
        if r.get::<u32>()? != VOTING_MARKER {
            return Err(DecodeError::Invalid);
        }
        let votes: u16 = r.get()?;
        r.bytes(usize::from(votes) * VoteRecord::BYTES)?;
        let pending: u16 = r.get()?;
        let start = r.position();
        r.bytes(usize::from(pending) * PENDING_VOTE_BYTES)?;
        Ok((start, usize::from(pending)))
    })();
    parse.map_err(|_| status::UNAUTHORIZED)
}

fn vote_refund_callback(
    input: &MessageInput<'_>,
    message: InternalMessage<'_>,
    sender: Address,
    _header: CallbackHeader,
) -> Result<MessageOutput> {
    let (start, len) = pending_array(input.state)?;
    let mut low = 0;
    let mut high = len;
    while low < high {
        let middle = low + (high - low) / 2;
        let at = start + middle * PENDING_VOTE_BYTES + VoteRecord::BYTES + 1;
        let id = u64::from_le_bytes(
            input.state[at..at + 8]
                .try_into()
                .map_err(|_| status::MALFORMED)?,
        );
        if id < message.method_id {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    if low == len {
        return Err(status::UNAUTHORIZED);
    }
    let at = start + low * PENDING_VOTE_BYTES;
    let record = VoteRecord::from_bytes(&input.state[at..at + VoteRecord::BYTES])
        .map_err(|_| status::MALFORMED)?;
    let kind = at + VoteRecord::BYTES;
    let id = u64::from_le_bytes(
        input.state[kind + 1..kind + 9]
            .try_into()
            .map_err(|_| status::MALFORMED)?,
    );
    let reclaim = input.state[kind] == 1;
    if id == 0
        || id != message.method_id
        || record.proposal != sender
        || !matches!(input.state[kind], 0 | 1)
        || message
            .extra
            .iter()
            .any(|c| ![NACKL_CURRENCY_ID, SHELL_CURRENCY_ID].contains(&c.currency_id))
        || amount_of(message.extra, NACKL_CURRENCY_ID) != if reclaim { 0 } else { record.total() }
    {
        return Err(status::UNAUTHORIZED);
    }
    let mut patches = Vec::new();
    if !reclaim {
        const LOCKED: usize = 1 + 2 * 64 + 4 + 4 + 8 + 16 + 16 + 1;
        let locked = u128::from_le_bytes(
            input.state[LOCKED..LOCKED + 16]
                .try_into()
                .map_err(|_| status::MALFORMED)?,
        );
        let locked = locked.checked_add(record.total()).ok_or(status::FULL)?;
        patches.push(StatePatch {
            offset: LOCKED as u32,
            old_len: 16,
            new_bytes: locked.to_le_bytes().to_vec(),
        });
    }
    // A failed request never removed custody from the child. Restore the
    // active record on decode; do not credit it to the spendable lock.
    patches.push(StatePatch {
        offset: kind as u32,
        old_len: 1,
        new_bytes: vec![if reclaim { 3 } else { 2 }],
    });
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(patches),
        StateOutputMode::FullReplace => {
            let mut state = input.state.to_vec();
            for patch in patches {
                let at = patch.offset as usize;
                state[at..at + patch.old_len as usize].copy_from_slice(&patch.new_bytes);
            }
            StateUpdate::FullReplace(state)
        }
    };
    // Native failure already returned the currencies. Only custody accounting
    // changes; no reward, sync, retry, Root call, transfer or event is triggered.
    Ok(Out::new().finish_update(update))
}

fn open_proposal(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) -> Result<()> {
    common::shell_only(input.message.extra())?;
    let tee_market_api::FundedPropose {
        proposal: mut args,
        business_funding,
    } = args(input.message.body())?;
    if args.amount == 0
        || args.amount > s.locked
        || s.wallet_key.is_some_and(|key| key != args.wallet_key)
        || !matches!(args.choice, CHOICE_YES | CHOICE_NO)
        || !tee_market_api::canonical_endpoint(&args.endpoint)
    {
        return Err(status::MALFORMED);
    }
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(status::UNAUTHORIZED);
    };
    args.request_id = message.created_lt;
    if args.request_id == 0
        || s.pending_votes
            .iter()
            .any(|p| p.callback_id == args.request_id)
    {
        return Err(status::MALFORMED);
    }
    let attached = amount_of(input.message.extra(), SHELL_CURRENCY_ID);
    if business_funding > attached {
        return Err(status::NOT_COVERED);
    }
    let transfer = business_funding
        .checked_sub(BOOSTS_ROUTE + CALLBACK_FEE)
        .ok_or(status::NOT_COVERED)?;
    let required = business_funding
        .checked_add(keep(s))
        .ok_or(status::NOT_COVERED)?;
    if transfer < tee_market_api::PROPOSAL_CREATION_FEE || available(input, s) < required {
        return Err(status::NOT_COVERED);
    }
    s.wallet_key = Some(args.wallet_key);
    s.locked -= args.amount;
    s.pending_votes.push(PendingVote {
        callback_id: args.request_id,
        reclaim: false,
        record: VoteRecord {
            id: 0,
            proposal: s.mining_root,
            choice: args.choice,
            locked: args.amount,
            free: 0,
        },
    });
    out.send_with_handler(
        s.mining_root,
        method::ROOT_PROPOSE,
        vec![
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: args.amount,
            },
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: transfer,
            },
        ],
        args.to_body(),
        MINING_FUEL,
        args.request_id,
    );
    s.paid_out += business_funding;
    Ok(())
}

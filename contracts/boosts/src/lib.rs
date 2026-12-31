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
    Address, BoostsCounts, BoostsPaidArgs, Decode, DecodeError, Encode, EpochLevelUpdate,
    IdleCredit, LevelUpdate, NacklReply, Reader, Reclaim, TapInput, Vote, VoteResult, BOOSTS_ROUTE,
    CALLBACK_FEE, CHOICE_NO, CHOICE_YES, MAX_CLAIM_PORTIONS, MINING_FUEL,
    MINING_VOTE_OPENED_EVENT_CLASS, ROLE_PUBLICATION, ROOT_FEE, ROOT_REPLY_FUNDING,
    SHELL_CURRENCY_ID,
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
    /// The Root has not confirmed the effective level for this epoch.
    pub const NO_EFFECTIVE_LEVEL: u64 = 4;
    /// A paid minute is definitively outside one admitted provider window.
    pub const PROVIDER_NOT_ADMITTED: u64 = 5;
    /// Native history or the paid interval is missing, invalid or incomplete.
    pub const PROVIDER_HISTORY_UNKNOWN: u64 = 6;
    /// The aggregate report does not carry authenticated minute boundaries.
    pub const LEGACY_PAID_BOUNDS: u64 = 7;
    /// Exclusive paid coverage exceeds the receiver's actual second+1.
    pub const FUTURE_PAID_BOUNDS: u64 = 8;
    /// Root readiness or migration membership is not configured.
    pub const REWARD_NOT_READY: u64 = 9;
}

/// One delivered portion: the level at delivery and the SHELL paid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub level: u8,
    pub amount: u128,
    /// G10 provider id of the recorded work.
    pub provider: [u8; 32],
}

impl Encode for Work {
    fn encode(&self, out: &mut Vec<u8>) {
        self.level.encode(out);
        self.amount.encode(out);
        self.provider.encode(out);
    }
}

fn decode_work(r: &mut Reader<'_>) -> core::result::Result<Work, DecodeError> {
    let w = Work {
        level: r.get()?,
        amount: r.get()?,
        provider: r.get()?,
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

/// The original result of a deterministic Series IV purchase, keyed by the expected level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurchaseReceipt {
    pub before: u8,
    pub root_sent: bool,
    pub balance: u128,
    pub price: u64,
}
// All current levels are below 128. Legacy receipts never set this bit
// and always reported root_sent=1; keep their original bytes and receipt size.
const RECEIPT_NOT_SENT: u8 = 0x80;
const PURCHASE_RECEIPT_BYTES: usize =
    1 + core::mem::size_of::<u128>() + core::mem::size_of::<u64>();

fn receipt_level(packed: u8, previous: Option<u8>) -> core::result::Result<u8, DecodeError> {
    let before = packed & !RECEIPT_NOT_SENT;
    if !(72..MAX_LEVEL).contains(&before) || previous.is_some_and(|last| last >= before) {
        return Err(DecodeError::Invalid);
    }
    Ok(before)
}

const _: () = assert!(MAX_LEVEL < RECEIPT_NOT_SENT);
impl PurchaseReceipt {
    fn before_byte(&self) -> u8 {
        self.before | if self.root_sent { 0 } else { RECEIPT_NOT_SENT }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedAttempt {
    pub generation: u32,
    pub receipt: PurchaseReceipt,
    pub reset: u8,
}

/// Boosts state. Like the TVM `Miner`, the work is kept only for the current
/// Native-confirmed population assignment. At most two assignments are
/// needed: the current epoch and the next effective epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveLevel {
    pub epoch: u64,
    pub level: u8,
}

impl Encode for EffectiveLevel {
    fn encode(&self, out: &mut Vec<u8>) {
        self.epoch.encode(out);
        self.level.encode(out);
    }
}
impl Decode for EffectiveLevel {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let v = Self {
            epoch: r.get()?,
            level: r.get()?,
        };
        if !v.epoch.is_multiple_of(EPOCH_BLOCKS) || v.level > MAX_LEVEL {
            return Err(DecodeError::Invalid);
        }
        Ok(v)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingLevel {
    /// A native Init cannot request a callback; only this tagged initial
    /// join accepts the ordinary authenticated Root reply.
    pub initial_join: bool,
    pub sent_epoch: u64,
    pub level: u8,
    pub unlocked: u128,
    pub imported: u128,
}
impl Encode for PendingLevel {
    fn encode(&self, out: &mut Vec<u8>) {
        // Old records use only aligned epochs. The low bit marks the ordinary
        // initial reply, without adding bytes or changing existing records.
        (self.sent_epoch | u64::from(self.initial_join)).encode(out);
        self.level.encode(out);
        self.unlocked.encode(out);
        self.imported.encode(out);
    }
}
impl Decode for PendingLevel {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let packed_epoch: u64 = r.get()?;
        let v = Self {
            initial_join: packed_epoch & 1 != 0,
            sent_epoch: packed_epoch & !1,
            level: r.get()?,
            unlocked: r.get()?,
            imported: r.get()?,
        };
        if !v.sent_epoch.is_multiple_of(EPOCH_BLOCKS)
            || v.level > MAX_LEVEL
            || (v.unlocked != 0 && v.imported != 0)
            || (v.initial_join && (v.level != 0 || v.unlocked != 0 || v.imported != 0))
        {
            return Err(DecodeError::Invalid);
        }
        Ok(v)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    pub previous: Option<EffectiveLevel>,
    pub effective: Option<EffectiveLevel>,
    pub pending: Option<PendingLevel>,
    /// Actual Root custody adjustments not yet sent (or definitely refused).
    pub unlocked: u128,
    pub imported: u128,
}
impl Membership {
    fn level_at(&self, epoch: u64) -> Option<u8> {
        if self.pending.is_some_and(|p| {
            p.sent_epoch < epoch && self.effective.is_none_or(|a| a.level != p.level)
        }) {
            return None;
        }
        self.effective
            .filter(|a| a.epoch <= epoch)
            .or(self.previous.filter(|a| a.epoch <= epoch))
            .map(|a| a.level)
    }
    fn routes_needed(&self, level: u8) -> u128 {
        let queued = self.unlocked != 0 || self.imported != 0;
        let changed = self.pending.is_some_and(|p| p.level != level);
        u128::from(queued || changed) + u128::from(self.unlocked != 0 && self.imported != 0)
    }
    fn confirm(&mut self, next: EffectiveLevel) {
        if self.effective.is_none_or(|a| a.epoch < next.epoch) {
            self.previous = self.effective;
        }
        self.effective = Some(next);
    }
}
impl Encode for Membership {
    fn encode(&self, out: &mut Vec<u8>) {
        self.previous.encode(out);
        self.effective.encode(out);
        self.pending.encode(out);
        self.unlocked.encode(out);
        self.imported.encode(out);
    }
}
impl Decode for Membership {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let v = Self {
            previous: r.get()?,
            effective: r.get()?,
            pending: r.get()?,
            unlocked: r.get()?,
            imported: r.get()?,
        };
        if v.previous
            .is_some_and(|a| v.effective.is_none_or(|b| a.epoch >= b.epoch))
        {
            return Err(DecodeError::Invalid);
        }
        Ok(v)
    }
}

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
    /// Mandatory current membership record, including its initial pending join.
    pub membership: Option<Membership>,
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

    fn validate_amount(locked: u128, free: u128) -> core::result::Result<(), DecodeError> {
        if locked.checked_add(free).is_none_or(|amount| amount == 0) {
            return Err(DecodeError::Invalid);
        }
        Ok(())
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
        Self::validate_amount(v.locked, v.free)?;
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

    /// A signed import is locally held before its Root custody adjustment
    /// is acknowledged. Only recognized custody may start a new ballot.
    fn voting_custody_ready(&self) -> bool {
        self.membership.as_ref().is_some_and(|m| {
            m.imported == 0 && m.pending.is_none_or(|pending| pending.imported == 0)
        })
    }

    pub fn portions(&self) -> usize {
        self.taps.len() + self.old_taps.len()
    }
}

fn encode_work_header(count: usize, code: &[u8; 32], out: &mut Vec<u8>) {
    if count == 0 || *code == [0; 32] {
        (count as u16 | WORK_PROVIDER).encode(out);
    } else {
        (count as u16 | WORK_PROVIDER | WORK_CODE).encode(out);
        code.encode(out);
    }
}

fn encode_taps(taps: &[Work], code: &[u8; 32], out: &mut Vec<u8>) {
    encode_work_header(taps.len(), code, out);
    for w in taps {
        w.encode(out);
    }
}

type Taps = (Vec<Work>, [u8; 32]);

fn decode_taps(r: &mut Reader<'_>) -> core::result::Result<Taps, DecodeError> {
    let raw: u16 = r.get()?;
    let n = raw & !(WORK_PROVIDER | WORK_CODE);
    if raw & WORK_PROVIDER == 0
        || usize::from(n) > MAX_EPOCH_PORTIONS
        || (raw & WORK_CODE != 0 && n == 0)
    {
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
        taps.push(decode_work(r)?);
    }
    Ok((taps, code))
}

impl BoostsState {
    fn encode_before_work(&self, out: &mut Vec<u8>) {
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
        self.epoch_start.encode(out);
        self.epoch_start_old.encode(out);
    }

    fn encode_after_work(&self, out: &mut Vec<u8>) {
        self.catalog.encode(out);
        (self.purchases.len() as u8).encode(out);
        for purchase in &self.purchases {
            purchase.before_byte().encode(out);
            purchase.balance.encode(out);
            purchase.price.encode(out);
        }
        self.encode_after_receipts(out);
    }

    fn encode_after_receipts(&self, out: &mut Vec<u8>) {
        self.generation.encode(out);
        match &self.failure {
            None => 0u8.encode(out),
            Some(f) => {
                1u8.encode(out);
                f.generation.encode(out);
                f.receipt.before_byte().encode(out);
                f.receipt.balance.encode(out);
                f.receipt.price.encode(out);
                f.reset.encode(out);
            }
        }
        self.credited_through.encode(out);
    }

    fn encode_before_votes(&self, out: &mut Vec<u8>) {
        self.encode_before_work(out);
        encode_taps(&self.taps, &self.taps_code, out);
        encode_taps(&self.old_taps, &self.old_taps_code, out);
        self.encode_after_work(out);
    }

    fn encode_votes(&self, out: &mut Vec<u8>) {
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
    }

    fn encode_after_votes(&self, out: &mut Vec<u8>) {
        if let Some(migration) = &self.migration {
            migration::MARKER.encode(out);
            migration.encode(out);
        }
        if let Some(membership) = &self.membership {
            out.extend_from_slice(b"ELVL");
            membership.encode(out);
        }
    }
}

impl Encode for BoostsState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_before_votes(out);
        self.encode_votes(out);
        self.encode_after_votes(out);
    }
}

impl Decode for BoostsState {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Self::decode_parts(r, false, None, false).map(|(s, _, _)| s)
    }
}

type DecodedParts = (BoostsState, Option<(usize, usize)>, bool);

impl BoostsState {
    fn decode_parts(
        r: &mut Reader<'_>,
        preserve_votes: bool,
        work: Option<CreditWork>,
        mutate_votes: bool,
    ) -> core::result::Result<DecodedParts, DecodeError> {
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
            membership: None,
            epoch_start: r.get()?,
            epoch_start_old: r.get()?,
            taps: {
                if let Some(w) = work {
                    r.bytes(w.current_bytes)?;
                    Vec::new()
                } else {
                    let (t, c) = decode_taps(r)?;
                    codes.0 = c;
                    t
                }
            },
            old_taps: {
                if let Some(w) = work {
                    r.bytes(w.old_bytes)?;
                    Vec::new()
                } else {
                    let (t, c) = decode_taps(r)?;
                    codes.1 = c;
                    t
                }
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
        if work.is_some() {
            // Ordinary work never reads or changes purchase receipts. Their
            // encoded u128 balance and u64 price have no further codec constraints; verify all
            // row bounds and the same packed level/order before borrowing.
            let rows = r.bytes(usize::from(n) * PURCHASE_RECEIPT_BYTES)?;
            let mut previous = None;
            for row in rows.as_chunks::<PURCHASE_RECEIPT_BYTES>().0 {
                let before = receipt_level(row[0], previous)?;
                previous = Some(before);
            }
        } else {
            for _ in 0..n {
                let packed: u8 = r.get()?;
                let before = receipt_level(packed, s.purchases.last().map(|last| last.before))?;
                s.purchases.push(PurchaseReceipt {
                    before,
                    root_sent: packed & RECEIPT_NOT_SENT == 0,
                    balance: r.get()?,
                    price: r.get()?,
                });
            }
        }
        s.generation = r.get()?;
        s.failure = match r.get::<u8>()? {
            0 => None,
            1 => {
                let generation: u32 = r.get()?;
                let packed: u8 = r.get()?;
                let before = packed & !RECEIPT_NOT_SENT;
                if generation >= s.generation || !(CERTAIN_LEVEL..MAX_LEVEL).contains(&before) {
                    return Err(DecodeError::Invalid);
                }
                let receipt = PurchaseReceipt {
                    before,
                    root_sent: packed & RECEIPT_NOT_SENT == 0,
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
        s.credited_through = r.get()?;
        let rest_at = r.position();
        let rest = r.bytes(r.remaining())?;
        let mut r = Reader::new(rest);
        let mut voting = None;
        let has_voting_wire = rest.get(..4) == Some(&VOTING_MARKER.to_le_bytes()[..]);
        if has_voting_wire {
            let _: u32 = r.get()?;
            if preserve_votes {
                skip_paid_votes(&mut r)?;
                voting = Some((rest_at, rest_at + r.position()));
            } else if let Some(len) = work
                .filter(|_| !mutate_votes)
                .map(|_| canonical_vote_wire(&rest[r.position()..]))
                .transpose()?
                .flatten()
            {
                r.bytes(len)?;
                voting = Some((rest_at, rest_at + r.position()));
            } else {
                let n: u16 = r.get()?;
                // Full ordinary work decodes the canonical vote records even
                // though it does not change their custody. A strictly ordered
                // sequence proves uniqueness in one pass. Older records can
                // be in any insertion order: validate their independent keys
                // without sorting or changing the stored records themselves.
                let bounded = work.is_some();
                let mut ordered = true;
                for _ in 0..n {
                    let record: VoteRecord = r.get()?;
                    if bounded {
                        ordered &= s
                            .votes
                            .last()
                            .is_none_or(|last| (last.id, last.choice) < (record.id, record.choice));
                    } else if s
                        .votes
                        .iter()
                        .any(|r| r.id == record.id && r.choice == record.choice)
                    {
                        return Err(DecodeError::Invalid);
                    }
                    s.votes.push(record);
                }
                if bounded && !ordered {
                    check_unique_vote_keys(s.votes.iter().map(|v| (v.id, v.choice)))?;
                }
                let n: u16 = r.get()?;
                let mut unchanged = bounded && !mutate_votes;
                for _ in 0..n {
                    let record: VoteRecord = r.get()?;
                    let kind: u8 = r.get()?;
                    let callback_id = r.get()?;
                    match kind {
                        0 | 1 => {
                            unchanged &= s
                                .pending_votes
                                .last()
                                .is_none_or(|last| last.callback_id <= callback_id);
                            s.pending_votes.push(PendingVote {
                                record,
                                reclaim: kind == 1,
                                callback_id,
                            });
                        }
                        2 => unchanged = false, // A native refusal consumed this fixed-size slot.
                        // The reclaim did not execute; custody is still in the child.
                        3 => {
                            unchanged = false;
                            s.record(record).map_err(|_| DecodeError::Invalid)?;
                        }
                        _ => return Err(DecodeError::Invalid),
                    }
                }
                if s.votes.is_empty() && n == 0 {
                    return Err(DecodeError::Invalid);
                }
                // Every record has been decoded and all duplicate keys and
                // pending tags checked. Without a restoration/tombstone or
                // change in the stable pending sort order, the fixed-width
                // wire is byte-identical to encode_votes. Copy it once.
                if unchanged {
                    voting = Some((rest_at, rest_at + r.position()));
                }
            }
        }
        if r.peek(migration::MARKER.len()) == Some(migration::MARKER.as_slice()) {
            r.bytes(migration::MARKER.len())?;
            s.migration = Some(r.get()?);
        }
        if r.bytes(4)? != b"ELVL" {
            return Err(DecodeError::Invalid);
        }
        s.membership = Some(r.get()?);
        if s.wallet_key.is_none() {
            return Err(DecodeError::Invalid);
        }
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok((s, voting, has_voting_wire))
    }
}

/// A fixed VoteRecord has no representation constraints on id, proposal or
/// choice. Read its exact bounded row, validate the same nonzero checked
/// amount as the owned codec, and return the key used for uniqueness.
fn checked_vote_key(row: &[u8; VoteRecord::BYTES]) -> core::result::Result<(u64, u8), DecodeError> {
    let choice_at = 8 + 64;
    let amount_at = choice_at + 1;
    let locked = u128::from_le_bytes(row[amount_at..amount_at + 16].try_into().unwrap());
    let free = u128::from_le_bytes(row[amount_at + 16..].try_into().unwrap());
    VoteRecord::validate_amount(locked, free)?;
    Ok(vote_key(row))
}

fn vote_key(row: &[u8; VoteRecord::BYTES]) -> (u64, u8) {
    (
        u64::from_le_bytes(row[..8].try_into().unwrap()),
        row[8 + 64],
    )
}

/// Exact uniqueness of independent keys, not a persisted reordering. When
/// the complete key fits in a u64, compare that compact representation; wider
/// IDs retain the original tuple comparison without any truncation.
fn check_unique_vote_keys(
    keys: impl Iterator<Item = (u64, u8)> + Clone,
) -> core::result::Result<(), DecodeError> {
    if keys.clone().all(|(id, _)| id <= u64::MAX >> 8) {
        let mut compact: Vec<_> = keys
            .map(|(id, choice)| (id << 8) | u64::from(choice))
            .collect();
        compact.sort_unstable();
        if compact.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(DecodeError::Invalid);
        }
    } else {
        let mut full: Vec<_> = keys.collect();
        full.sort_unstable();
        if full.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(DecodeError::Invalid);
        }
    }
    Ok(())
}

/// Canonical full-mode ordinary voting section, excluding its marker.
/// Active votes keep their original insertion order. Any pending ordering
/// or restoration that needs normalization uses the existing owned decoder.
fn canonical_vote_wire(raw: &[u8]) -> core::result::Result<Option<usize>, DecodeError> {
    let mut r = Reader::new(raw);
    let n: u16 = r.get()?;
    let votes = r.bytes(usize::from(n) * VoteRecord::BYTES)?;
    let rows = votes.as_chunks::<{ VoteRecord::BYTES }>().0;
    let mut previous = None;
    let mut inversion = None;
    let mut multiple = false;
    for (i, row) in rows.iter().enumerate() {
        let key = checked_vote_key(row)?;
        if previous.is_some_and(|last| last >= key) {
            if inversion.is_some() {
                multiple = true;
            } else {
                inversion = Some(i);
            }
        }
        previous = Some(key);
    }
    if let Some(i) = inversion {
        // One strict adjacent inversion, with its predecessor below the
        // smaller key and its successor above the larger, becomes strictly
        // increasing by a logical swap. No stored record is actually moved.
        // All other permutations (including equal keys) require full sort.
        let high = vote_key(&rows[i - 1]);
        let low = vote_key(&rows[i]);
        let unique_swap = !multiple
            && high > low
            && (i < 2 || vote_key(&rows[i - 2]) < low)
            && (i + 1 == rows.len() || high < vote_key(&rows[i + 1]));
        if !unique_swap {
            // Every complete row was validated above. The encoder does not
            // sort active votes. Validate independent keys and preserve the
            // original insertion bytes verbatim.
            check_unique_vote_keys(rows.iter().map(vote_key))?;
        }
    }
    let m: u16 = r.get()?;
    if n == 0 && m == 0 {
        return Err(DecodeError::Invalid);
    }
    let pending = r.bytes(usize::from(m) * PENDING_VOTE_BYTES)?;
    let mut previous = None;
    for row in pending.as_chunks::<PENDING_VOTE_BYTES>().0 {
        checked_vote_key(row[..VoteRecord::BYTES].try_into().unwrap())?;
        match row[VoteRecord::BYTES] {
            0 | 1 => {}
            2 | 3 => return Ok(None),
            _ => return Err(DecodeError::Invalid),
        }
        let callback_id = u64::from_le_bytes(row[VoteRecord::BYTES + 1..].try_into().unwrap());
        if previous.is_some_and(|last| last > callback_id) {
            return Ok(None);
        }
        previous = Some(callback_id);
    }
    Ok(Some(r.position()))
}

/// Paid work and ordinary credit never read or mutate the persisted voting region.
/// Use the same fixed-width bounds check as the native membership callback,
/// leaving all vote custody and restoration tombstones to the vote decoder.
fn skip_paid_votes(r: &mut Reader<'_>) -> core::result::Result<(), DecodeError> {
    let n: u16 = r.get()?;
    r.bytes(usize::from(n) * VoteRecord::BYTES)?;
    let m: u16 = r.get()?;
    r.bytes(usize::from(m) * PENDING_VOTE_BYTES)?;
    if n == 0 && m == 0 {
        return Err(DecodeError::Invalid);
    }
    Ok(())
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
    let wallet_key = constructor_wallet_key(input.message.body())?;
    let migration = migration::initialize(input, mining_root)?;
    let mut s = BoostsState {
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
        wallet_key: Some(wallet_key),
        root_level: None,
        membership: Some(Membership::default()),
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
    // Native Init cannot request callbacks. This sole funded ordinary join
    // carries the actual Root tariff and its ordinary reply route. Root
    // authenticates the canonical address; the tagged pending record admits
    // only the matching initial reply. Never resend an uncertain join.
    if available(input, &s)
        < ROOT_FEE + tee_market_api::ROOT_INITIAL_JOIN_ROUTE + tee_market_api::BOOSTS_INIT_ROUTE
    {
        return Err(status::NOT_COVERED);
    }
    out.send_with_fuel(
        s.mining_root,
        method::ROOT_INITIAL_JOIN,
        common::shell(ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE),
        wallet_key.to_body(),
        tee_market_api::ROOT_INITIAL_JOIN_FUEL,
    );
    s.membership
        .as_mut()
        .expect("constructor membership")
        .pending = Some(PendingLevel {
        initial_join: true,
        sent_epoch: epoch_of(input.context.block_seq_no.into()),
        level: 0,
        unlocked: 0,
        imported: 0,
    });
    Ok(finish(out, &s))
}

/// The pinned SDK validates the whole ACDP body in `input.deploy()` before
/// this call, but does not expose deploy_meta. The canonical Wallet uses the
/// flags=0 selected-code envelope, whose final field-list length is u16le at
/// byte 284. Accept exactly the single public 32-byte key field and nothing
/// else. Native Root independently verifies the full canonical sender.
fn constructor_wallet_key(body: &[u8]) -> Result<[u8; 32]> {
    if body.get(4..6) != Some(&[0, 0]) {
        return Err(status::MALFORMED);
    }
    let len = u16::from_le_bytes(
        body.get(284..286)
            .ok_or(status::MALFORMED)?
            .try_into()
            .map_err(|_| status::MALFORMED)?,
    ) as usize;
    // One field: 4-byte list header, 5-byte field header, name, 32 bytes.
    if len != 4 + 5 + "wallet_key".len() + 32 {
        return Err(status::MALFORMED);
    }
    let metadata = body
        .get(body.len().checked_sub(len).ok_or(status::MALFORMED)?..)
        .ok_or(status::MALFORMED)?;
    let fields = decode_event_fields(metadata).map_err(|_| status::MALFORMED)?;
    let [EventField {
        name,
        value: EventValue::Data(key),
    }] = fields.as_slice()
    else {
        return Err(status::MALFORMED);
    };
    if name != "wallet_key"
        || metadata != common::event_fields(&[("wallet_key", EventValue::Data(key.clone()))])
    {
        return Err(status::MALFORMED);
    }
    key.as_slice().try_into().map_err(|_| status::MALFORMED)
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
    input: &MessageInput<'_>,
    out: &mut Out,
    name: &str,
    (before, end): (u8, u8),
    price: u128,
    balance: u128,
    root_sent: bool,
) {
    let mut fields = vec![
        ("balance", EventValue::U128(balance)),
        ("level_after", EventValue::U64(end.into())),
        ("level_before", EventValue::U64(before.into())),
        ("price", EventValue::U128(price)),
        ("root_sent", EventValue::U64(root_sent.into())),
    ];
    if let CanonicalMessage::Internal(m) = input.message {
        if let Some(nonce) = m.callback_handler_method_id {
            fields.push(("nonce", EventValue::U64(nonce)));
        }
    }
    fields.sort_by_key(|f| f.0);
    out.event(name, &[addr(input.destination)], &fields);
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
    root: Address,
    before: u8,
    end: u8,
) -> Result<(u128, u32, u8)> {
    let mut reads = input
        .internal_event_reads()
        .map_err(|_| status::NOT_READY)?
        .into_iter()
        .filter(|(read, _)| {
            !(read.source == common::avm(root)
                && read.event_class == tee_market_api::ROOT_EPOCH_PREPARED_CLASS)
        });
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
            input,
            out,
            event::PURCHASE_REPLAYED,
            (f.receipt.before, f.reset),
            f.receipt.price.into(),
            f.receipt.balance,
            f.receipt.root_sent,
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
            input,
            out,
            event::PURCHASE_REPLAYED,
            (receipt.before, receipt.before + 1),
            receipt.price.into(),
            receipt.balance,
            receipt.root_sent,
        );
        return Ok(());
    }
    if s.level != b.expected_level {
        return Err(status::MALFORMED);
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
    let required = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    // Funding must arrive with this command, even if the account is rich.
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < required
        || available(input, s) < required + keep(s)
    {
        return Err(status::NOT_COVERED);
    }
    let (price, chance, reset) = purchase_price(input, s.catalog, s.mining_root, before, end)?;
    if chance == 0 {
        return Err(status::CLOSED);
    }
    let me = addr(input.destination);
    if s.balance < price {
        return Err(status::NOT_COVERED);
    }
    s.balance -= price;
    let won = attempt_succeeds(&input.context.block_rand, &me, s.generation, before, chance);
    if !won {
        let receipt = PurchaseReceipt {
            before,
            root_sent: false,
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
        let before_sync = s.paid_out;
        sync(input, out, s, true, 0)?;
        let root_sent = s.paid_out != before_sync;
        s.failure.as_mut().expect("set above").receipt.root_sent = root_sent;
        if !membership_funded(input, s) {
            return Err(status::NOT_COVERED);
        }
        purchase_event(
            input,
            out,
            event::ATTEMPT_FAILED,
            (before, reset),
            price,
            s.balance,
            root_sent,
        );
        roll(input, out, s);
        return Ok(());
    }
    s.level = end;
    let before_sync = s.paid_out;
    sync(input, out, s, true, 0)?;
    let root_sent = s.paid_out != before_sync;
    if !membership_funded(input, s) {
        return Err(status::NOT_COVERED);
    }
    purchase_event(
        input,
        out,
        event::LEVEL,
        (before, end),
        price,
        s.balance,
        root_sent,
    );
    if before >= 72 {
        s.purchases.push(PurchaseReceipt {
            before,
            root_sent,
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
fn sync(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    force: bool,
    unlocked: u128,
) -> Result<()> {
    sync_level(input, out, s, force, unlocked, 0)
}

const MEMBERSHIP_ROUTE: u128 = tee_market_api::BOOSTS_MEMBERSHIP_FUNDING;

/// A funded pending final level can wait for the definitive native outcome.
fn membership_funded(input: &MessageInput<'_>, s: &BoostsState) -> bool {
    available(input, s) >= keep(s)
        && s.membership.as_ref().is_some_and(|m| {
            m.pending.is_some() || (s.root_level == Some(s.level) && m.effective.is_some())
        })
}

fn sync_level(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    _force: bool,
    unlocked: u128,
    imported: u128,
) -> Result<()> {
    sync_level_with_claims(input, out, s, unlocked, imported, claim_keep(s))
}

fn sync_level_with_claims(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    unlocked: u128,
    imported: u128,
    claim_reserve: u128,
) -> Result<()> {
    let Some(wallet_key) = s.wallet_key else {
        return Ok(());
    };
    let view = SyncView {
        root: s.mining_root,
        wallet_key,
        level: s.level,
        root_level: s.root_level,
        claim_reserve,
        available: available(input, s),
    };
    let m = s.membership.as_mut().ok_or(status::MALFORMED)?;
    s.paid_out += sync_membership(input, out, view, m, unlocked, imported)?;
    Ok(())
}

/// The fields needed by membership sync, also available from a small callback
/// view without decoding work, receipts or vote records.
#[derive(Clone, Copy)]
struct SyncView {
    root: Address,
    wallet_key: [u8; 32],
    level: u8,
    root_level: Option<u8>,
    claim_reserve: u128,
    available: u128,
}

fn sync_membership(
    input: &MessageInput<'_>,
    out: &mut Out,
    view: SyncView,
    m: &mut Membership,
    unlocked: u128,
    imported: u128,
) -> Result<u128> {
    // Each actual adjustment is kept until its native result is known.
    m.unlocked = m.unlocked.checked_add(unlocked).ok_or(status::FULL)?;
    m.imported = m.imported.checked_add(imported).ok_or(status::FULL)?;
    if m.pending.is_some() {
        return Ok(0);
    }
    if view.root_level == Some(view.level)
        && m.effective.is_some()
        && m.unlocked == 0
        && m.imported == 0
    {
        return Ok(0);
    }
    if view.available < view.claim_reserve + m.routes_needed(view.level).max(1) * MEMBERSHIP_ROUTE {
        return Ok(0);
    }
    let old_level = view.root_level.ok_or(status::MALFORMED)?;
    let imported = core::mem::take(&mut m.imported);
    // An imported join must be recognized before its queued withdrawal.
    let unlocked = if imported == 0 {
        core::mem::take(&mut m.unlocked)
    } else {
        0
    };
    let pending = PendingLevel {
        initial_join: false,
        sent_epoch: epoch_of(input.context.block_seq_no.into()),
        level: view.level,
        unlocked,
        imported,
    };
    out.send_with_callback(
        view.root,
        method::ROOT_LEVEL_TRANSITION,
        common::shell(ROOT_FEE),
        EpochLevelUpdate(LevelUpdate {
            unlocked,
            wallet_key: view.wallet_key,
            join: false,
            old_level,
            new_level: view.level,
            imported,
        })
        .to_body(),
        tee_market_api::ROOT_LEVEL_TRANSITION_FUEL,
    );
    m.pending = Some(pending);
    Ok(MEMBERSHIP_ROUTE)
}

/// Locate the only fields the native level callback can change. Array counts
/// permit constant-time skips even for very large work/vote states; unrelated
/// business records are neither decoded nor rewritten (including vote tombstones).
struct LevelCallbackState {
    view: SyncView,
    root_level_at: usize,
    root_level_len: usize,
    membership_at: usize,
    membership: Membership,
}
impl LevelCallbackState {
    fn decode(raw: &[u8], available: u128) -> core::result::Result<Self, DecodeError> {
        let mut r = Reader::new(raw);
        if r.get::<u8>()? != ROLE_BOOSTS {
            return Err(DecodeError::Invalid);
        }
        r.bytes(64)?; // wallet
        let root = r.get()?;
        r.bytes(4 + 4 + 8 + 16 + 16)?;
        let level = r.get::<u8>()?;
        r.bytes(16)?; // locked
        let wallet_key = r.get::<Option<[u8; 32]>>()?.ok_or(DecodeError::Invalid)?;
        let root_level_at = r.position();
        let root_level = r.get::<Option<u8>>()?;
        let root_level_len = r.position() - root_level_at;
        if level > MAX_LEVEL || root_level.is_some_and(|l| l > MAX_LEVEL) {
            return Err(DecodeError::Invalid);
        }
        r.bytes(16)?;
        let mut claims = 0u128;
        for _ in 0..2 {
            let slot = WorkSlot::decode(&mut r)?;
            claims += slot.funding(raw);
        }
        r.bytes(64)?; // catalog
        let receipts: u8 = r.get()?;
        if receipts > MAX_LEVEL - 72 {
            return Err(DecodeError::Invalid);
        }
        r.bytes(usize::from(receipts) * 25)?;
        r.bytes(4)?; // generation
        match r.get::<u8>()? {
            0 => {}
            1 => {
                r.bytes(30)?;
            }
            _ => return Err(DecodeError::Invalid),
        }
        r.bytes(8)?; // credited_through, always encoded with membership
        if r.peek(4) == Some(&VOTING_MARKER.to_le_bytes()[..]) {
            r.bytes(4)?;
            let count: u16 = r.get()?;
            r.bytes(usize::from(count) * VoteRecord::BYTES)?;
            let count: u16 = r.get()?;
            r.bytes(usize::from(count) * PENDING_VOTE_BYTES)?;
        }
        if r.peek(4) == Some(migration::MARKER.as_slice()) {
            r.bytes(4)?;
            let _: migration::Migration = r.get()?;
        }
        if r.bytes(4)? != b"ELVL" {
            return Err(DecodeError::Invalid);
        }
        let membership_at = r.position();
        let membership = r.get::<Membership>()?;
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(Self {
            view: SyncView {
                root,
                wallet_key,
                level,
                root_level,
                claim_reserve: claims,
                available,
            },
            root_level_at,
            root_level_len,
            membership_at,
            membership,
        })
    }

    fn finish(self, input: &MessageInput<'_>, out: Out) -> Result<MessageOutput> {
        let root_level = self.view.root_level.to_bytes();
        let membership = self.membership.to_bytes();
        let mut patches = Vec::new();
        let old_root_end = self.root_level_at + self.root_level_len;
        if input.state[self.root_level_at..old_root_end] != root_level {
            patches.push(StatePatch {
                offset: self.root_level_at as u32,
                old_len: self.root_level_len as u32,
                new_bytes: root_level,
            });
        }
        if input.state[self.membership_at..] != membership {
            patches.push(StatePatch {
                offset: self.membership_at as u32,
                old_len: (input.state.len() - self.membership_at) as u32,
                new_bytes: membership,
            });
        }
        let size = patches.iter().fold(input.state.len(), |len, p| {
            len - p.old_len as usize + p.new_bytes.len()
        });
        if size > common::MAX_STATE_BYTES && size > input.state.len() {
            return Err(status::FULL);
        }
        let update = match input.required_state_output_mode {
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(patches),
            StateOutputMode::FullReplace => {
                // FullReplace is required only for the small account image.
                // Copy unchanged ranges once; variable option/tail widths are safe.
                let mut state = Vec::with_capacity(size);
                let mut at = 0;
                for patch in patches {
                    let next = patch.offset as usize;
                    state.extend_from_slice(&input.state[at..next]);
                    state.extend_from_slice(&patch.new_bytes);
                    at = next + patch.old_len as usize;
                }
                state.extend_from_slice(&input.state[at..]);
                StateUpdate::FullReplace(state)
            }
        };
        Ok(out.finish_update(update))
    }
}

/// The initial ordinary reply uses the same bounded state access as the
/// later native callbacks. It cannot consume a pending ordinary transition.
fn initial_joined(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    let from = internal_caller(input, status::UNAUTHORIZED)?;
    let mut state =
        LevelCallbackState::decode(input.state, amount_of(input.extra, SHELL_CURRENCY_ID))
            .map_err(|_| status::MALFORMED)?;
    if from != state.view.root || state.view.root_level.is_some() {
        return Err(status::UNAUTHORIZED);
    }
    let pending = state
        .membership
        .pending
        .take()
        .ok_or(status::UNAUTHORIZED)?;
    if !pending.initial_join {
        return Err(status::UNAUTHORIZED);
    }
    let mut out = Out::new();
    finish_level_confirmation(input, &mut out, &mut state, pending, input.message.body())?;
    state.finish(input, out)
}

fn finish_level_confirmation(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut LevelCallbackState,
    pending: PendingLevel,
    body: &[u8],
) -> Result<()> {
    let m = &mut state.membership;
    // A success without a receiver-epoch result is ambiguous. It
    // must never clear the pending delta, retry it or invent an epoch.
    let (epoch, level): (u64, u8) = args(body)?;
    if level != pending.level
        || !epoch.is_multiple_of(EPOCH_BLOCKS)
        || epoch <= pending.sent_epoch
        || epoch > epoch_of(input.context.block_seq_no.into()) + EPOCH_BLOCKS
        || m.effective.is_some_and(|a| a.epoch > epoch)
    {
        return Err(status::MALFORMED);
    }
    let join = state.view.root_level.is_none();
    // Custody-only adjustments do not invalidate or advance the existing
    // confirmed population boundary. An initial join still must confirm.
    if join || m.effective.is_none_or(|a| a.level != level) {
        m.confirm(EffectiveLevel { epoch, level });
    }
    state.view.root_level = Some(level);
    out.event(
        event::SYNCED,
        &[addr(input.destination)],
        &[
            ("join", EventValue::U64(join.into())),
            ("level", EventValue::U64(level.into())),
        ],
    );
    sync_membership(input, out, state.view, m, 0, 0)?;
    Ok(())
}

fn level_callback(input: &MessageInput<'_>) -> Result<MessageOutput> {
    let (CanonicalMessage::Internal(message), Caller::Internal(from)) =
        (input.message, input.caller)
    else {
        return Err(status::UNAUTHORIZED);
    };
    let header = message.callback.ok_or(status::UNAUTHORIZED)?;
    let mut state =
        LevelCallbackState::decode(input.state, amount_of(input.extra, SHELL_CURRENCY_ID))
            .map_err(|_| status::MALFORMED)?;
    if message.source != from
        || addr(from) != state.view.root
        || header.cause_address != input.destination
    {
        return Err(status::UNAUTHORIZED);
    }
    let m = &mut state.membership;
    let pending = m.pending.take().ok_or(status::UNAUTHORIZED)?;
    if pending.initial_join {
        return Err(status::UNAUTHORIZED);
    }
    let mut out = Out::new();
    if header.status_code == 0 {
        finish_level_confirmation(input, &mut out, &mut state, pending, message.body)?;
    } else {
        // Only a definitive native rejection restores these actual obligations.
        m.unlocked = m
            .unlocked
            .checked_add(pending.unlocked)
            .ok_or(status::FULL)?;
        m.imported = m
            .imported
            .checked_add(pending.imported)
            .ok_or(status::FULL)?;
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
    state.finish(input, out)
}

fn dropped_event(
    out: &mut Out,
    me: Address,
    reason: u64,
    epoch: u64,
    n: u64,
    amount: u128,
    free_shell: u128,
) {
    out.event(
        event::DROPPED,
        &[me],
        &[
            ("amount", EventValue::U128(amount)),
            ("epoch", EventValue::U64(epoch)),
            ("free_shell", EventValue::U128(free_shell)),
            ("portions", EventValue::U64(n)),
            ("reason", EventValue::U64(reason)),
        ],
    );
}

fn work_sum(taps: &[Work]) -> u128 {
    taps.iter().fold(0u128, |a, w| a.saturating_add(w.amount))
}

/// Encode the compact TapReward ABI body from checked retained Work in order.
/// The epoch appears once, not once per original row. The amount is the same
/// saturating sum used by the existing claim event (not reward aggregation).
fn claim_body(epoch: u64, wallet_key: [u8; 32], taps: &[Work], code: [u8; 32]) -> (Vec<u8>, u128) {
    let mut body = tee_market_api::TapReward::compact_body_header(epoch, wallet_key, taps.len())
        .expect("checked work slot");
    let mut amount = 0u128;
    for work in taps {
        work.encode(&mut body);
        amount = amount.saturating_add(work.amount);
    }
    code.encode(&mut body);
    (body, amount)
}

/// The existing canonical native read results, reused for all PAID checks.
type EventReads<'a> = [(InternalEventReadRequest, Vec<ReadableEvent<'a>>)];

/// Checked borrowed value of the exact one-field canonical AvmEventFieldList
/// (the SDK's count, zero reserved word, name length, kind, value length,
/// ascending single ASCII name and exact value with no trailing bytes).
/// Callers enforce the field-specific value shape before use.
fn single_event_field<'a>(fields: &'a [u8], name: &[u8], kind: u8) -> Option<&'a [u8]> {
    let [1, 0, 0, 0, n0, n1, k, v0, v1, rest @ ..] = fields else {
        return None;
    };
    if *k != kind || usize::from(u16::from_le_bytes([*n0, *n1])) != name.len() {
        return None;
    }
    let value = rest.strip_prefix(name)?;
    (value.len() == usize::from(u16::from_le_bytes([*v0, *v1]))).then_some(value)
}

/// Execution-only authenticated immutable prepared epochs. The native ring
/// retains at most five events, each with one or two actual committed IDs.
/// Missing, old/evicted or inconsistent proof retains the full fallback.

#[derive(Default)]
struct PreparedEpochs {
    epochs: [u64; 10],
    len: usize,
}

impl PreparedEpochs {
    fn read(input: &MessageInput<'_>, root: Address) -> Self {
        let Ok(reads) = input.internal_event_reads() else {
            return Self::default();
        };
        Self::from_reads(input, root, &reads)
    }

    fn from_reads(input: &MessageInput<'_>, root: Address, reads: &EventReads<'_>) -> Self {
        let mut matching = reads.iter().filter(|(read, _)| {
            read.source == common::avm(root)
                && read.event_class == tee_market_api::ROOT_EPOCH_PREPARED_CLASS
        });
        let Some((_, events)) = matching.next() else {
            return Self::default();
        };
        if matching.next().is_some() || events.len() > 5 {
            return Self::default();
        }
        let mut prepared = Self::default();
        for event in events {
            if event.event_class != tee_market_api::ROOT_EPOCH_PREPARED_CLASS
                || event.event_name != tee_market_api::event::ROOT_EPOCH_PREPARED
                || event.topics != [root.0.as_slice()]
                || event.time > input.context.block_time
            {
                return Self::default();
            }
            let Some(bytes) = single_event_field(event.fields_binary, b"epochs", 7) else {
                return Self::default();
            };
            if !matches!(bytes.len(), 8 | 16) {
                return Self::default();
            }
            let mut last = None;
            for raw in bytes.as_chunks::<8>().0 {
                let epoch = u64::from_le_bytes(*raw);
                if !epoch.is_multiple_of(EPOCH_BLOCKS) || last.is_some_and(|x| x >= epoch) {
                    return Self::default();
                }
                last = Some(epoch);
                prepared.epochs[prepared.len] = epoch;
                prepared.len += 1;
            }
        }
        prepared
    }
    fn contains(&self, epoch: u64) -> bool {
        self.epochs[..self.len].contains(&epoch)
    }
}

/// TVM `_processOldEpochRewards` / `_sendTapReward` + `_clearOldTaps`: once
/// the previous epoch is finished, its portions go to the root in one reward
/// request and are deleted at once. There is no reply to wait for: the root
/// pays NACKL if it still holds the epoch's history and does nothing
/// otherwise, so a request is sent exactly once per epoch.
fn send_old(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    cur: u64,
    prepared: &mut Option<PreparedEpochs>,
) {
    if s.epoch_start_old.saturating_add(EPOCH_BLOCKS) >= cur || s.old_taps.is_empty() {
        return;
    }
    let taps = core::mem::take(&mut s.old_taps);
    let code = core::mem::take(&mut s.old_taps_code);
    let epoch = s.epoch_start_old;
    let ready = prepared
        .get_or_insert_with(|| PreparedEpochs::read(input, s.mining_root))
        .contains(epoch);
    let shape = (taps.len(), work_levels(&taps).count_ones(), ready);
    send_claim(input, out, s, epoch, shape, claim_keep, |key| {
        if let Some(key) = key {
            let (body, amount) = claim_body(epoch, key, &taps, code);
            (Some(body), amount)
        } else {
            (None, work_sum(&taps))
        }
    });
}

/// The same funding and event policy for decoded or checked borrowed work.
fn send_claim(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    epoch: u64,
    shape: (usize, u32, bool),
    remaining_claims: impl FnOnce(&BoostsState) -> u128,
    encode: impl FnOnce(Option<[u8; 32]>) -> (Option<Vec<u8>>, u128),
) {
    let (n, levels, prepared) = shape;
    // The full fallback remains protected at admission. Only a genuine
    // immutable epoch-specific proof reduces this actual outgoing reserve.
    let fuel = if prepared {
        tee_market_api::root_claim_ready_fuel(n, levels)
    } else {
        tee_market_api::root_claim_fuel(n, levels)
    };
    let route = fuel + tee_market_api::DELIVERY_FEE;
    let key = s.wallet_key.filter(|_| {
        available(input, s) >= route + CALLBACK_FEE + tee_market_api::ROOT_CREDIT_REPLY_FUNDING
    });
    let (body, amount) = encode(key);
    let Some(body) = body else {
        dropped_event(
            out,
            addr(input.destination),
            dropped::NO_ROUTE,
            epoch,
            n as u64,
            amount,
            free_shell(input, s, remaining_claims(s)),
        );
        return;
    };
    out.send_with_callback(
        s.mining_root,
        method::ROOT_TAP_REWARD,
        common::shell(tee_market_api::ROOT_CREDIT_REPLY_FUNDING),
        body,
        fuel,
    );
    s.paid_out += tee_market_api::ROOT_CREDIT_REPLY_FUNDING + route + CALLBACK_FEE;
    out.event(
        event::CLAIM,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("epoch", EventValue::U64(epoch)),
            ("portions", EventValue::U64(n as u64)),
        ],
    );
}

/// TVM `getReward`/`acceptTap` prologue: request the finished previous
/// epoch's reward, and on the first action of a new epoch shift the current
/// work into the previous slot (TVM `_updateEpoch`), requesting it at once
/// when that epoch is finished too. Runs on every authenticated action, so no
/// owner call is needed.
fn roll(input: &MessageInput<'_>, out: &mut Out, s: &mut BoostsState) {
    roll_prepared(input, out, s, &mut None);
}

fn roll_prepared(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    prepared: &mut Option<PreparedEpochs>,
) {
    let cur = epoch_of(input.context.block_seq_no.into());
    send_old(input, out, s, cur, prepared);
    if s.epoch_start < cur {
        // `send_old` emptied any finished previous epoch, and the previous
        // epoch is always older than the current one, so nothing is lost.
        s.old_taps = core::mem::take(&mut s.taps);
        s.old_taps_code = core::mem::take(&mut s.taps_code);
        s.epoch_start_old = s.epoch_start;
        s.epoch_start = cur;
        send_old(input, out, s, cur, prepared);
    }
}

/// `boosts.paid` from its own wallet: one small epoch's paid work of a deal's
/// stream. The wallet authenticated the stream by its K1 address and paid
/// this Boosts' rent before forwarding it (owner decision of 23.11.2026), so
/// the Boosts trusts the body after checking its wallet and Root readiness.
fn reward_ready(reads: &EventReads<'_>, root: Address) -> bool {
    let Some((_, events)) = reads.iter().find(|(read, _)| {
        read.source == common::avm(root)
            && read.event_class == tee_market_api::ROOT_REWARD_READY_CLASS
    }) else {
        return false;
    };
    let Some(latest) = events.last() else {
        return false;
    };
    if latest.event_class != tee_market_api::ROOT_REWARD_READY_CLASS
        || latest.event_name != tee_market_api::event::ROOT_REWARD_READY
        || latest.topics != [root.0.as_slice()]
    {
        return false;
    }
    single_event_field(latest.fields_binary, b"configured", 2) == Some(&1u64.to_le_bytes())
}

fn paid(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    mut work: Option<&mut BorrowedWork>,
) -> Result<bool> {
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let p: BoostsPaidArgs = args(input.message.body())?;
    #[cfg(feature = "provider-eligibility-prototype")]
    let packet: tee_market_api::provider_minutes::PaidPacket<BoostsPaidArgs> =
        args(input.message.body())?;
    #[cfg(feature = "provider-eligibility-prototype")]
    let p = match &packet {
        tee_market_api::provider_minutes::PaidPacket::Legacy(report) => report,
        tee_market_api::provider_minutes::PaidPacket::Minutes(minutes) => &minutes.report,
    };
    let key = p.wallet_key;
    if s.wallet_key.is_some_and(|known| known != key) {
        return Err(status::UNAUTHORIZED);
    }
    let t = p.totals;
    if t.amount == 0 || t.paid_n == 0 {
        return Err(status::MALFORMED);
    }
    let reads = input.internal_event_reads();
    if s.migration_pending() || !reads.as_ref().is_ok_and(|r| reward_ready(r, s.mining_root)) {
        let claims = work
            .as_deref()
            .map_or_else(|| claim_keep(s), |w| w.claim_reserve(&input.state[1..]));
        dropped_event(
            out,
            addr(input.destination),
            dropped::REWARD_NOT_READY,
            epoch_of(input.context.block_seq_no.into()),
            1,
            t.amount,
            free_shell(input, s, claims),
        );
        return Ok(false);
    }
    // Reuse the already validated native read results for all three checks
    // on PAID. Decode the prepared ring only if an actual epoch is due.
    let reads = reads.expect("reward readiness requires valid native reads");
    let cur = epoch_of(input.context.block_seq_no.into());
    let due = claim_due(s, work.as_deref(), cur);
    let mut prepared = due.then(|| PreparedEpochs::from_reads(input, s.mining_root, &reads));
    roll_work_prepared(input, out, s, work.as_deref_mut(), &mut prepared);
    // Membership becomes effective only in a Root-confirmed future epoch.
    let (count, levels, previous_claims) = work.as_deref().map_or_else(
        || {
            (
                s.taps.len(),
                work_levels(&s.taps),
                tee_market_api::root_claim_funding(
                    s.old_taps.len(),
                    work_levels(&s.old_taps).count_ones(),
                ),
            )
        },
        |w| {
            (
                w.current_count(),
                w.current_levels(&input.state[1..]),
                w.old_funding(&input.state[1..]),
            )
        },
    );
    let current_claim = tee_market_api::root_claim_funding(count, levels.count_ones());
    let claims = current_claim + previous_claims;
    sync_level_with_claims(input, out, s, 0, 0, claims)?;
    let epoch = s.epoch_start;
    let Some(level) = s.membership.as_ref().and_then(|m| m.level_at(epoch)) else {
        dropped_event(
            out,
            addr(input.destination),
            dropped::NO_EFFECTIVE_LEVEL,
            epoch,
            1,
            t.amount,
            free_shell(input, s, claims),
        );
        return Ok(true);
    };
    #[cfg(feature = "provider-eligibility-prototype")]
    let mut omitted = Vec::new();
    #[cfg(feature = "provider-eligibility-prototype")]
    let t = {
        use tee_market_api::provider_minutes::PaidPacket;
        // Minute bounds are authenticated by the Stream and preserved by
        // Wallet. A legacy aggregate has no exact minute intervals; reject
        // only its mining contribution in this opt-in stage. Drain legacy
        // reports/claims before any future authority cutover.
        let PaidPacket::Minutes(minutes) = &packet else {
            dropped_event(
                out,
                addr(input.destination),
                dropped::LEGACY_PAID_BOUNDS,
                epoch,
                1,
                t.amount,
                free_shell(input, s, claims),
            );
            return Ok(true);
        };
        // One terminal paid coverage end may be now+1, the exclusive
        // bound including the current settlement second. Idle stays at now.
        let mut drop_mask = |mask, reason| -> Result<()> {
            let (amount, portions) = minutes
                .minutes
                .amount_and_portions(mask)
                .map_err(|_| status::MALFORMED)?;
            if amount != 0 {
                omitted.push((reason, portions, amount));
            }
            Ok(())
        };
        if !minutes.covered_at(now(input)) {
            drop_mask(u8::MAX, dropped::FUTURE_PAID_BOUNDS)?;
            for (reason, portions, amount) in omitted {
                dropped_event(
                    out,
                    addr(input.destination),
                    reason,
                    epoch,
                    portions,
                    amount,
                    free_shell(input, s, claims),
                );
            }
            return Ok(true);
        }
        let proof = provider_gate::admission_history_from_reads(
            input,
            s.mining_root,
            &p.provider_id,
            &reads,
        )
        .ok();
        let selection = minutes
            .select_admission(proof.as_ref())
            .map_err(|_| status::MALFORMED)?;
        drop_mask(selection.denied_mask, dropped::PROVIDER_NOT_ADMITTED)?;
        drop_mask(selection.unknown_mask, dropped::PROVIDER_HISTORY_UNKNOWN)?;
        if selection.totals.amount == 0 {
            for (reason, portions, amount) in omitted {
                dropped_event(
                    out,
                    addr(input.destination),
                    reason,
                    epoch,
                    portions,
                    amount,
                    free_shell(input, s, claims),
                );
            }
            return Ok(true);
        }
        // Exactly one original stream row and one Root tap, using the
        // sum of whole eligible minute stats. No per-minute reward floor,
        // waiting, backdating, or changes to the commercial payment.
        selection.totals
    };
    // Protect both already accepted slots. Each accepted new row increases
    // the current slot's exact liability only by the shape-dependent delta.
    let new_levels = levels | (1u128 << level);
    let new_claim =
        tee_market_api::root_claim_funding(count + 1, new_levels.count_ones()) - current_claim;
    let required = claims
        + membership_routes_needed(s) * MEMBERSHIP_ROUTE
        + tee_market_api::ROOT_GET_TAP_ROUTE
        + ROOT_FEE
        + new_claim;
    let reason = if count >= MAX_EPOCH_PORTIONS {
        Some(dropped::FULL)
    } else if available(input, s) < required {
        Some(dropped::NO_ROUTE)
    } else {
        None
    };
    if let Some(reason) = reason {
        // The payment itself stays with the seller; only its NACKL share is lost.
        let free = free_shell(input, s, claims);
        #[cfg(feature = "provider-eligibility-prototype")]
        for (reason, portions, amount) in omitted {
            dropped_event(
                out,
                addr(input.destination),
                reason,
                epoch,
                portions,
                amount,
                free,
            );
        }
        dropped_event(
            out,
            addr(input.destination),
            reason,
            epoch,
            1,
            t.amount,
            free,
        );
        return Ok(true);
    }
    // B §5: the epoch's work is accepted only if one code recorded all of it.
    let code = input.selected_code_id;
    let portion = Work {
        level,
        amount: t.amount,
        provider: p.provider_id,
    };
    if let Some(w) = work {
        w.append(portion, code);
    } else {
        if s.taps.is_empty() {
            s.taps_code = code;
        } else if s.taps_code != code {
            s.taps_code = tee_market_api::MIXED_BOOSTS_CODE;
        }
        s.taps.push(portion);
    }
    // TVM Miner.acceptTap → getTap: each delivery is one immediate tap.
    out.send_with_fuel(
        s.mining_root,
        method::ROOT_GET_TAP,
        common::shell(ROOT_FEE),
        TapInput {
            amount: t.amount,
            epoch,
            level,
            wallet_key: key,
            provider: p.provider_id,
            code,
        }
        .to_body(),
        tee_market_api::ROOT_GET_TAP_FUEL,
    );
    s.paid_out += ROOT_FEE + tee_market_api::ROOT_GET_TAP_ROUTE;
    let free = free_shell(input, s, claims + new_claim);
    #[cfg(feature = "provider-eligibility-prototype")]
    for (reason, portions, amount) in omitted {
        dropped_event(
            out,
            addr(input.destination),
            reason,
            epoch,
            portions,
            amount,
            free,
        );
    }
    out.event(
        event::PAID,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(t.amount)),
            ("cached", EventValue::U64(t.cached)),
            ("commission", EventValue::U128(t.commission)),
            ("free_shell", EventValue::U128(free)),
            ("input", EventValue::U64(t.input)),
            ("mining_epoch", EventValue::U64(t.epoch.into())),
            ("model_hash", EventValue::Data(p.model_hash.to_vec())),
            ("output", EventValue::U64(t.output)),
            ("paid_n", EventValue::U64(t.paid_n.into())),
            ("refused_n", EventValue::U64(t.refused_n.into())),
            ("stream", EventValue::Address(common::avm(p.stream))),
        ],
    );
    Ok(true)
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
const REPLY_ROUTE: u128 = ROOT_REPLY_FUNDING;

/// Funding already supplied for one reward request per nonempty stored epoch:
/// the request route, its native callback and the root's reward answer.
fn claim_keep(s: &BoostsState) -> u128 {
    tee_market_api::root_claim_funding(s.taps.len(), work_levels(&s.taps).count_ones())
        + tee_market_api::root_claim_funding(
            s.old_taps.len(),
            work_levels(&s.old_taps).count_ones(),
        )
}

/// Outstanding actual custody changes survive a definitive native refusal.
/// If both import and release are queued, recognize the import first.
fn membership_routes_needed(s: &BoostsState) -> u128 {
    s.membership
        .as_ref()
        .map_or(0, |m| m.routes_needed(s.level))
}

fn keep(s: &BoostsState) -> u128 {
    claim_keep(s) + membership_routes_needed(s) * MEMBERSHIP_ROUTE
}

/// The available input balance is after native pre-execution rent/charge.
/// Later unused receiver reserve credit is not yet materialized by the VM.
fn free_shell(input: &MessageInput<'_>, s: &BoostsState, claims: u128) -> u128 {
    available(input, s).saturating_sub(claims + membership_routes_needed(s) * MEMBERSHIP_ROUTE)
}

fn work_levels(work: &[Work]) -> u128 {
    work.iter()
        .fold(0u128, |levels, row| levels | (1u128 << row.level))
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
    if !s.voting_custody_ready() {
        return Err(status::NOT_READY);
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
            || handler == method::ROOT_LEVEL_TRANSITION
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

fn wallet_command_body<'a>(
    input: &MessageInput<'a>,
    owner: Address,
    sender: Address,
) -> Result<(&'a [u8], Option<u64>)> {
    let body = input.message.body();
    if sender != owner || !tee_market_api::nonce_stamped_boosts_command(input.message.method_id()) {
        return Ok((body, None));
    }
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(status::UNAUTHORIZED);
    };
    let (body, nonce) = body
        .split_at_checked(body.len().checked_sub(8).ok_or(status::MALFORMED)?)
        .ok_or(status::MALFORMED)?;
    tee_market_api::codec::body_bytes(body).map_err(|_| status::MALFORMED)?;
    let nonce = u64::from_le_bytes(nonce.try_into().map_err(|_| status::MALFORMED)?);
    if message
        .callback_handler_method_id
        .is_some_and(|handler| handler != nonce)
    {
        return Err(status::MALFORMED);
    }
    Ok((body, Some(nonce)))
}

fn owner_result(
    out: &mut Out,
    name: &str,
    me: Address,
    mut fields: Vec<(&str, EventValue)>,
    nonce: Option<u64>,
) {
    if let Some(nonce) = nonce {
        fields.push(("nonce", EventValue::U64(nonce)));
    }
    fields.sort_by_key(|f| f.0);
    out.event(name, &[me], &fields);
}

fn withdraw(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    body: &[u8],
    nonce: Option<u64>,
) -> Result<()> {
    let key: [u8; 32] = args(body)?;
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
    // Reserve the actual wallet payout before trying the reset route. The
    // post-sync check covers a queued correction even when confirmed level=0
    // and no NACKL is locked. No route is spent if this call is refused.
    let payout = if amount > 0 { BOOSTS_ROUTE } else { 0 };
    if available(input, s) < claim_keep(s) + payout {
        return Err(status::NOT_COVERED);
    }
    s.paid_out += payout;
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
    sync(input, out, s, recognized > 0, recognized)?;
    if !membership_funded(input, s) {
        return Err(status::NOT_COVERED);
    }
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
    }
    owner_result(
        out,
        event::WITHDRAWN,
        addr(input.destination),
        vec![
            ("amount", EventValue::U128(amount)),
            ("level_before", EventValue::U64(before.into())),
            ("shell", EventValue::U128(0)),
        ],
        nonce,
    );
    Ok(())
}

/// A checked persisted slot; offsets exclude the leading role byte.
#[derive(Clone, Copy)]
struct WorkSlot {
    start: usize,
    rows: usize,
    end: usize,
    count: usize,
    code: [u8; 32],
}
const WORK_BYTES: usize = 1 + 16 + 32;
impl WorkSlot {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let start = r.position();
        let flags: u16 = r.get()?;
        let count = usize::from(flags & !(WORK_PROVIDER | WORK_CODE));
        if flags & WORK_PROVIDER == 0
            || count > MAX_EPOCH_PORTIONS
            || (flags & WORK_CODE != 0 && count == 0)
        {
            return Err(DecodeError::Invalid);
        }
        let code = if flags & WORK_CODE != 0 {
            let code: [u8; 32] = r.get()?;
            if code == [0; 32] {
                return Err(DecodeError::Invalid);
            }
            code
        } else {
            [0; 32]
        };
        let rows = r.position();
        r.bytes(count * WORK_BYTES)?;
        Ok(Self {
            start,
            rows,
            end: r.position(),
            count,
            code,
        })
    }
    fn checked_levels(self, rest: &[u8]) -> core::result::Result<u128, DecodeError> {
        // Validate every canonical Work level once and obtain the exact
        // execution-only shape. No amount/provider is decoded or copied.
        let rows = rest[self.rows..self.end].as_chunks::<WORK_BYTES>().0;
        let Some(first) = rows.first() else {
            return Ok(0);
        };
        let level = first[0];
        if level > MAX_LEVEL {
            return Err(DecodeError::Invalid);
        }
        if rows.iter().all(|row| row[0] == level) {
            return Ok(1u128 << level);
        }
        let mut mask = 0u128;
        for row in rows {
            if row[0] > MAX_LEVEL {
                return Err(DecodeError::Invalid);
            }
            mask |= 1u128 << row[0];
        }
        Ok(mask)
    }
    /// A due claim needs both its validated exact level mask and its event
    /// amount. Compute them together from the same checked Work rows.
    fn checked_due(self, rest: &[u8]) -> core::result::Result<(u128, u128), DecodeError> {
        let rows = rest[self.rows..self.end].as_chunks::<WORK_BYTES>().0;
        let Some(first) = rows.first() else {
            return Ok((0, 0));
        };
        let level = first[0];
        if level > MAX_LEVEL {
            return Err(DecodeError::Invalid);
        }
        let mut mask_lo = if level < 64 { 1u64 << level } else { 0 };
        let mut mask_hi = if level >= 64 { 1u64 << (level - 64) } else { 0 };
        let mut previous = level;
        // A checked slot has at most MAX_EPOCH_PORTIONS (1024) rows.
        // Each 32-bit limb therefore sums to <2^42; accumulate exact lanes
        // without per-row u128 carry/overflow, then carry once at the end.
        const { assert!(MAX_EPOCH_PORTIONS <= 1024) };
        let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
        for row in rows {
            let other = row[0];
            if other != previous {
                if other > MAX_LEVEL {
                    return Err(DecodeError::Invalid);
                }
                if other < 64 {
                    mask_lo |= 1u64 << other;
                } else {
                    mask_hi |= 1u64 << (other - 64);
                }
                previous = other;
            }
            a += u64::from(u32::from_le_bytes(row[1..5].try_into().unwrap()));
            b += u64::from(u32::from_le_bytes(row[5..9].try_into().unwrap()));
            c += u64::from(u32::from_le_bytes(row[9..13].try_into().unwrap()));
            d += u64::from(u32::from_le_bytes(row[13..17].try_into().unwrap()));
        }
        b += a >> 32;
        c += b >> 32;
        d += c >> 32;
        let amount = if d > u64::from(u32::MAX) {
            u128::MAX
        } else {
            u128::from(a as u32)
                | (u128::from(b as u32) << 32)
                | (u128::from(c as u32) << 64)
                | (u128::from(d) << 96)
        };
        Ok((u128::from(mask_lo) | (u128::from(mask_hi) << 64), amount))
    }
    fn levels(self, rest: &[u8]) -> u128 {
        // Lightweight ordinary credit sees previously checked persisted rows.
        // On an inconsistent legacy image, reserve conservatively rather than
        // report free obligations as zero.
        self.checked_levels(rest).unwrap_or(u128::MAX)
    }
    fn funding(self, rest: &[u8]) -> u128 {
        tee_market_api::root_claim_funding(self.count, self.levels(rest).count_ones())
    }
    fn claim(
        self,
        rest: &[u8],
        epoch: u64,
        key: Option<[u8; 32]>,
        checked_amount: Option<u128>,
    ) -> (Option<Vec<u8>>, u128) {
        // The persisted Work rows are exactly the compact wire representation.
        // Copy them once, preserving order and every individual amount/level/provider.
        let rows = &rest[self.rows..self.end];
        let sum = checked_amount.unwrap_or_else(|| {
            rows.as_chunks::<WORK_BYTES>()
                .0
                .iter()
                .fold(0u128, |sum, row| {
                    sum.saturating_add(u128::from_le_bytes(row[1..17].try_into().unwrap()))
                })
        });
        let body = key.map(|key| {
            let mut body = tee_market_api::TapReward::compact_body_header(epoch, key, self.count)
                .expect("checked work slot");
            body.extend_from_slice(rows);
            self.code.encode(&mut body);
            body
        });
        (body, sum)
    }
}
/// Original encoded layout for skipping work in the existing state decoder.
#[derive(Clone, Copy)]
struct CreditWork {
    current: WorkSlot,
    old: WorkSlot,
    epoch: u64,
    old_epoch: u64,
    current_bytes: usize,
    old_bytes: usize,
}
impl CreditWork {
    fn layout(rest: &[u8]) -> core::result::Result<Self, DecodeError> {
        let mut r = Reader::new(rest);
        r.bytes(2 * 64 + 4 + 4 + 8 + 16 + 16 + 1 + 16)?;
        let _: Option<[u8; 32]> = r.get()?;
        let _: Option<u8> = r.get()?;
        let epoch = r.get()?;
        let old_epoch = r.get()?;
        let current = WorkSlot::decode(&mut r)?;
        let old = WorkSlot::decode(&mut r)?;
        Ok(Self {
            current,
            old,
            epoch,
            old_epoch,
            current_bytes: current.end - current.start,
            old_bytes: old.end - old.start,
        })
    }
    fn needs_roll(self, cur: u64) -> bool {
        self.epoch != cur
            || (self.old.count != 0 && self.old_epoch.saturating_add(EPOCH_BLOCKS) < cur)
    }
}
/// Execution-only view. No new persisted bytes. A shift retains the actual
/// original current slot as old; a paid report appends only its checked row.
struct BorrowedWork {
    layout: CreditWork,
    current: Option<WorkSlot>,
    old: Option<WorkSlot>,
    current_mask: Option<u128>,
    old_mask: Option<u128>,
    current_due_amount: Option<u128>,
    old_due_amount: Option<u128>,
    appended: Option<Work>,
    code: [u8; 32],
    shifted: bool,
}
impl BorrowedWork {
    fn new(layout: CreditWork) -> Self {
        Self {
            layout,
            current: (layout.current.count != 0).then_some(layout.current),
            old: (layout.old.count != 0).then_some(layout.old),
            current_mask: None,
            old_mask: None,
            current_due_amount: None,
            old_due_amount: None,
            appended: None,
            code: layout.current.code,
            shifted: false,
        }
    }
    fn current_count(&self) -> usize {
        self.current.map_or(0, |slot| slot.count) + usize::from(self.appended.is_some())
    }
    fn current_levels(&self, rest: &[u8]) -> u128 {
        self.current.map_or(0, |slot| {
            self.current_mask.unwrap_or_else(|| slot.levels(rest))
        }) | self.appended.as_ref().map_or(0, |row| 1u128 << row.level)
    }
    fn old_funding(&self, rest: &[u8]) -> u128 {
        self.old.map_or(0, |slot| {
            tee_market_api::root_claim_funding(
                slot.count,
                self.old_mask
                    .unwrap_or_else(|| slot.levels(rest))
                    .count_ones(),
            )
        })
    }
    fn claim_reserve(&self, rest: &[u8]) -> u128 {
        tee_market_api::root_claim_funding(
            self.current_count(),
            self.current_levels(rest).count_ones(),
        ) + self.old_funding(rest)
    }
    fn append(&mut self, work: Work, code: [u8; 32]) {
        if self.current_count() == 0 {
            self.code = code;
        } else if self.code != code {
            self.code = tee_market_api::MIXED_BOOSTS_CODE;
        }
        self.appended = Some(work);
    }
    fn send_old(
        &mut self,
        input: &MessageInput<'_>,
        out: &mut Out,
        s: &mut BoostsState,
        cur: u64,
        prepared: &mut Option<PreparedEpochs>,
    ) {
        if s.epoch_start_old.saturating_add(EPOCH_BLOCKS) >= cur {
            return;
        }
        if let Some(slot) = self.old.take() {
            let epoch = s.epoch_start_old;
            let rest = &input.state[1..];
            let ready = prepared
                .get_or_insert_with(|| PreparedEpochs::read(input, s.mining_root))
                .contains(epoch);
            let shape = (
                slot.count,
                self.old_mask
                    .take()
                    .unwrap_or_else(|| slot.levels(rest))
                    .count_ones(),
                ready,
            );
            let amount = self.old_due_amount.take();
            send_claim(
                input,
                out,
                s,
                epoch,
                shape,
                |_| self.claim_reserve(rest),
                |key| slot.claim(rest, epoch, key, amount),
            );
        }
    }
    fn roll(
        &mut self,
        input: &MessageInput<'_>,
        out: &mut Out,
        s: &mut BoostsState,
        prepared: &mut Option<PreparedEpochs>,
    ) {
        let cur = epoch_of(input.context.block_seq_no.into());
        self.send_old(input, out, s, cur, prepared);
        if s.epoch_start < cur {
            self.old = self.current.take();
            self.old_mask = self.current_mask.take();
            self.old_due_amount = self.current_due_amount.take();
            self.code = [0; 32];
            self.shifted = true;
            s.epoch_start_old = s.epoch_start;
            s.epoch_start = cur;
            self.send_old(input, out, s, cur, prepared);
        }
    }
    /// A sparse exact replacement plan in original byte coordinates. A retained
    /// row is never copied into a new patch merely because its slot moved.
    fn patches(&self) -> Vec<(usize, usize, Vec<u8>)> {
        let mut out = Vec::new();
        let current = self.layout.current;
        let old = self.layout.old;
        if self.shifted {
            let mut new = Vec::new();
            encode_work_header(self.current_count(), &self.code, &mut new);
            if let Some(work) = self.appended {
                work.encode(&mut new);
            }
            if self.old.is_some() {
                // The old slot is the original current slot, preserved in place.
                out.push((current.start + 1, current.start + 1, new));
                out.push((old.start + 1, old.end + 1, Vec::new()));
            } else {
                encode_work_header(0, &[0; 32], &mut new);
                out.push((current.start + 1, old.end + 1, new));
            }
        } else {
            let old_removed = self.old.is_none() && old.count != 0;
            if let Some(work) = self.appended {
                let mut header = Vec::new();
                encode_work_header(self.current_count(), &self.code, &mut header);
                out.push((current.start + 1, current.rows + 1, header));
                let mut row = Vec::new();
                work.encode(&mut row);
                if old_removed {
                    encode_work_header(0, &[0; 32], &mut row);
                    out.push((old.start + 1, old.end + 1, row));
                } else {
                    out.push((old.start + 1, old.start + 1, row));
                }
            } else if old_removed {
                let mut empty = Vec::new();
                encode_work_header(0, &[0; 32], &mut empty);
                out.push((old.start + 1, old.end + 1, empty));
            }
        }
        out
    }
}
fn claim_due(s: &BoostsState, work: Option<&BorrowedWork>, cur: u64) -> bool {
    let (current_count, old_count) = work.map_or_else(
        || (s.taps.len(), s.old_taps.len()),
        |w| (w.current_count(), w.old.map_or(0, |slot| slot.count)),
    );
    (old_count != 0 && s.epoch_start_old.saturating_add(EPOCH_BLOCKS) < cur)
        || (current_count != 0 && s.epoch_start.saturating_add(EPOCH_BLOCKS) < cur)
}

fn roll_work(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    work: Option<&mut BorrowedWork>,
) {
    roll_work_prepared(input, out, s, work, &mut None);
}
fn roll_work_prepared(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    work: Option<&mut BorrowedWork>,
    prepared: &mut Option<PreparedEpochs>,
) {
    if let Some(work) = work {
        work.roll(input, out, s, prepared);
    } else {
        roll_prepared(input, out, s, prepared);
    }
}

/// Update the bounded work/credit prefix and membership tail, never copy or
/// serialize the unrelated voting region in a large patch-mode account.
fn finish_paid(
    input: &MessageInput<'_>,
    out: Out,
    s: &BoostsState,
    voting: Option<(usize, usize)>,
) -> Result<MessageOutput> {
    let Some((start, end)) = voting else {
        return Ok(finish(out, s));
    };
    let start = start + 1;
    let end = end + 1;
    let mut prefix = vec![ROLE_BOOSTS];
    s.encode_before_votes(&mut prefix);
    let mut tail = Vec::new();
    s.encode_after_votes(&mut tail);
    finish_borrowed(
        input,
        out,
        &[
            (0, &input.state[..start], prefix.as_slice()),
            (end, &input.state[end..], tail.as_slice()),
        ],
    )
}

/// A validated same-epoch count with no earned idle interval changes only
/// the two fixed counter fields. Keep every other canonical byte verbatim.
fn finish_counts_only(input: &MessageInput<'_>, out: Out, s: &BoostsState) -> MessageOutput {
    const AT: usize = 1 + 2 * 64;
    let mut counts = [0u8; 8];
    counts[..4].copy_from_slice(&s.offers.to_le_bytes());
    counts[4..].copy_from_slice(&s.deals.to_le_bytes());
    if input.required_state_output_mode == StateOutputMode::FullReplace {
        let mut state = input.state.to_vec();
        state[AT..AT + 8].copy_from_slice(&counts);
        out.finish_raw(state)
    } else {
        let patches = if input.state[AT..AT + 8] == counts {
            Vec::new()
        } else {
            vec![StatePatch {
                offset: AT as u32,
                old_len: 8,
                new_bytes: counts.to_vec(),
            }]
        };
        out.finish_update(StateUpdate::DataPatchList(patches))
    }
}

fn finish_credit(
    input: &MessageInput<'_>,
    out: Out,
    s: &BoostsState,
    voting: Option<(usize, usize)>,
    work: Option<BorrowedWork>,
    canonical_fallback: bool,
) -> Result<MessageOutput> {
    let Some(work) = work else {
        return finish_paid(input, out, s, voting);
    };
    let start = work.layout.current.start + 1;
    let end = work.layout.old.end + 1;
    let mut prefix = vec![ROLE_BOOSTS];
    s.encode_before_work(&mut prefix);
    let mut middle = Vec::new();
    s.catalog.encode(&mut middle);
    // The full decoder checked all receipt rows and their exact span above.
    let receipt_start = end + s.catalog.0.len();
    let count = usize::from(*input.state.get(receipt_start).ok_or(status::MALFORMED)?);
    let receipt_end = receipt_start + 1 + count * PURCHASE_RECEIPT_BYTES;
    middle.extend_from_slice(
        input
            .state
            .get(receipt_start..receipt_end)
            .ok_or(status::MALFORMED)?,
    );
    s.encode_after_receipts(&mut middle);
    let mut parts = vec![(0, start, prefix)];
    parts.extend(work.patches());
    if let Some((vstart, vend)) = voting {
        let vstart = vstart + 1;
        let vend = vend + 1;
        let mut tail = Vec::new();
        s.encode_after_votes(&mut tail);
        parts.push((end, vstart, middle));
        parts.push((vend, input.state.len(), tail));
    } else {
        // Full-replace still decodes and validates the ordinary voting tail.
        // In patch mode a missing borrowed voting region means no votes.
        s.encode_votes(&mut middle);
        s.encode_after_votes(&mut middle);
        parts.push((end, input.state.len(), middle));
    }
    if input.required_state_output_mode == StateOutputMode::DataPatchList {
        let segments: Vec<_> = parts
            .iter()
            .map(|(start, end, new)| (*start, &input.state[*start..*end], new.as_slice()))
            .collect();
        match borrowed_patches(input, &segments)? {
            Some(patches) => return Ok(out.finish_update(StateUpdate::DataPatchList(patches))),
            None if !canonical_fallback => return Err(status::FULL),
            None => {}
        }
        // Only owned vote settlements may fall back to the original canonical
        // patch assembler. The settlement has already run; serialize the same
        // validated state once and let common::respond enforce the SDK bounds.
    }
    // Full replacement or canonical settlement fallback: copy each retained
    // span once, using the original byte coordinates of the sparse plan.
    let size = parts
        .iter()
        .try_fold(input.state.len(), |len, (start, end, new)| {
            len.checked_sub(end.checked_sub(*start)?)?
                .checked_add(new.len())
        })
        .ok_or(status::FULL)?;
    if size > common::MAX_STATE_BYTES && size > input.state.len() {
        return Err(status::FULL);
    }
    let mut state = Vec::with_capacity(size);
    let mut at = 0;
    for (start, end, new) in parts {
        if start < at || end < start || end > input.state.len() {
            return Err(status::MALFORMED);
        }
        state.extend_from_slice(&input.state[at..start]);
        state.extend_from_slice(&new);
        at = end;
    }
    state.extend_from_slice(&input.state[at..]);
    Ok(out.finish_raw(state))
}

fn finish_borrowed(
    input: &MessageInput<'_>,
    out: Out,
    segments: &[(usize, &[u8], &[u8])],
) -> Result<MessageOutput> {
    let patches = borrowed_patches(input, segments)?.ok_or(status::FULL)?;
    Ok(out.finish_update(StateUpdate::DataPatchList(patches)))
}

/// Returns None only when the sparse representation does not fit the SDK.
fn borrowed_patches(
    input: &MessageInput<'_>,
    segments: &[(usize, &[u8], &[u8])],
) -> Result<Option<Vec<StatePatch>>> {
    let size = segments
        .iter()
        .try_fold(input.state.len(), |len, (_, old, new)| {
            len.checked_sub(old.len())?.checked_add(new.len())
        })
        .ok_or(status::FULL)?;
    if size > common::MAX_STATE_BYTES && size > input.state.len() {
        return Err(status::FULL);
    }
    let mut patches = Vec::new();
    let mut patch_bytes = 0usize;
    for &(offset, old, new) in segments {
        if old == new {
            continue;
        }
        let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        let suffix = old
            .iter()
            .rev()
            .zip(new.iter().rev())
            .take(old.len().min(new.len()) - prefix)
            .take_while(|(a, b)| a == b)
            .count();
        let changed = &new[prefix..new.len() - suffix];
        patch_bytes = patch_bytes.checked_add(changed.len()).ok_or(status::FULL)?;
        if patches.len() == common::MAX_PATCH_RANGES || patch_bytes > common::MAX_PATCH_BYTES {
            return Ok(None);
        }
        patches.push(StatePatch {
            offset: u32::try_from(offset + prefix).map_err(|_| status::FULL)?,
            old_len: u32::try_from(old.len() - prefix - suffix).map_err(|_| status::FULL)?,
            new_bytes: changed.to_vec(),
        });
    }
    Ok(Some(patches))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    process_work(input, true)
}

// Tests can retain the original decoded execution as an independent oracle.
fn process_work(input: &MessageInput<'_>, borrow_work: bool) -> Result<MessageOutput> {
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    if input.message.is_callback() {
        if input.message.method_id() == method::ROOT_LEVEL_TRANSITION {
            return level_callback(input);
        }
        return claim_callback(input);
    }
    if input.message.method_id() == method::BOOSTS_INITIAL_JOINED {
        return initial_joined(input);
    }
    let (&role, rest) = input.state.split_first().ok_or(status::MALFORMED)?;
    if role != ROLE_BOOSTS {
        return Err(status::MALFORMED);
    }
    let m = input.message.method_id();
    let ordinary_work = matches!(
        m,
        method::BOOSTS_PAID
            | method::BOOSTS_COUNTS
            | method::BOOSTS_IDLE_CREDIT
            | method::BOOSTS_NACKL
    );
    // These ordinary authenticated settlements change custody/votes only.
    // Borrow unchanged work and purchase bytes, but fully decode/normalize
    // and mutate the voting region exactly as before.
    let vote_settlement = matches!(
        m,
        method::BOOSTS_INITIAL_VOTE | method::BOOSTS_VOTE_RESULT | method::BOOSTS_RECLAIM_RESULT
    );
    let preserve_votes =
        ordinary_work && input.required_state_output_mode == StateOutputMode::DataPatchList;
    let mut work = if vote_settlement && borrow_work {
        let layout = CreditWork::layout(rest).map_err(|_| status::MALFORMED)?;
        let mut borrowed = BorrowedWork::new(layout);
        borrowed.current_mask = Some(
            layout
                .current
                .checked_levels(rest)
                .map_err(|_| status::MALFORMED)?,
        );
        borrowed.old_mask = Some(
            layout
                .old
                .checked_levels(rest)
                .map_err(|_| status::MALFORMED)?,
        );
        Some(borrowed)
    } else if ordinary_work && borrow_work {
        let layout = CreditWork::layout(rest).map_err(|_| status::MALFORMED)?;
        let mut borrowed = BorrowedWork::new(layout);
        let cur = epoch_of(input.context.block_seq_no.into());
        if input.required_state_output_mode == StateOutputMode::FullReplace
            || m == method::BOOSTS_PAID
            || layout.needs_roll(cur)
        {
            if layout.epoch.saturating_add(EPOCH_BLOCKS) < cur {
                let (levels, amount) = layout
                    .current
                    .checked_due(rest)
                    .map_err(|_| status::MALFORMED)?;
                borrowed.current_mask = Some(levels);
                borrowed.current_due_amount = Some(amount);
            } else {
                borrowed.current_mask = Some(
                    layout
                        .current
                        .checked_levels(rest)
                        .map_err(|_| status::MALFORMED)?,
                );
            }
            if layout.old_epoch.saturating_add(EPOCH_BLOCKS) < cur {
                let (levels, amount) = layout
                    .old
                    .checked_due(rest)
                    .map_err(|_| status::MALFORMED)?;
                borrowed.old_mask = Some(levels);
                borrowed.old_due_amount = Some(amount);
            } else {
                borrowed.old_mask = Some(
                    layout
                        .old
                        .checked_levels(rest)
                        .map_err(|_| status::MALFORMED)?,
                );
            }
        }
        Some(borrowed)
    } else {
        None
    };
    let (mut s, voting, has_voting_wire) = BoostsState::decode_parts(
        &mut Reader::new(rest),
        preserve_votes,
        work.as_ref().map(|w| w.layout),
        vote_settlement,
    )
    .map_err(|_| status::MALFORMED)?;
    let mut out = Out::new();
    let body = input.message.body();
    if m == method::RECEIVE {
        common::shell_only(input.message.extra())?;
        common::empty_json(body)?;
        return Ok(finish(out, &s));
    }
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let (body, nonce) = wallet_command_body(input, s.wallet, sender)?;
    if matches!(
        m,
        method::BOOSTS_MIGRATION_CHECK_KEY
            | method::BOOSTS_MIGRATION_SET
            | method::BOOSTS_MIGRATION_FUND
            | method::BOOSTS_MIGRATION_CANCEL
    ) {
        migration::apply(input, &mut out, &mut s, sender, body, nonce)?;
        return Ok(finish(out, &s));
    }
    if s.migration_pending()
        && !matches!(
            m,
            method::BOOSTS_COUNTS | method::BOOSTS_PAID | method::CODE_UPGRADE
        )
    {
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
        return finish_credit(input, out, &s, voting, work, vote_settlement);
    }
    if m == method::BOOSTS_NACKL {
        if sender != s.mining_root {
            return Err(status::UNAUTHORIZED);
        }
        nackl(input, &mut out, &mut s)?;
        roll_work(input, &mut out, &mut s, work.as_mut());
        return finish_credit(input, out, &s, voting, work, vote_settlement);
    }
    if m == method::BOOSTS_VOTE_RESULT || m == method::BOOSTS_RECLAIM_RESULT {
        vote_result(
            input,
            &mut out,
            &mut s,
            sender,
            m == method::BOOSTS_RECLAIM_RESULT,
        )?;
        return finish_credit(input, out, &s, voting, work, vote_settlement);
    }
    if m == method::BOOSTS_VOTE {
        if sender != s.wallet {
            return Err(status::UNAUTHORIZED);
        }
        roll(input, &mut out, &mut s);
        vote(input, &mut out, &mut s)?;
        sync(input, &mut out, &mut s, false, 0)?;
        return Ok(finish(out, &s));
    }
    common::shell_only(input.message.extra())?;
    if m == method::BOOSTS_IDLE_CREDIT {
        if sender != s.mining_root {
            return Err(status::UNAUTHORIZED);
        }
        let c: IdleCredit = args(body)?;
        roll_work(input, &mut out, &mut s, work.as_mut());
        credit(input, &mut out, &mut s, c);
        return finish_credit(input, out, &s, voting, work, vote_settlement);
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
        let output = finish(out, &s);
        #[cfg(feature = "provider-eligibility-prototype")]
        let output = {
            let mut output = output;
            use tee_market_api::provider_admission::{EVENT_CLASS, PROVIDER_ELIGIBILITY_PACKAGE};
            for (index, send) in output.outbound_intents.iter().enumerate() {
                if send.method_id == method::ROOT_PROPOSE {
                    let proposal: tee_market_api::Propose = common::args(&send.body)?;
                    let provider = common::crypto::sha256(&proposal.endpoint);
                    let source = tee_market_api::k1::provider_eligibility(
                        &s.mining_root,
                        &PROVIDER_ELIGIBILITY_PACKAGE,
                        &provider,
                    );
                    output
                        .outbound_event_reads
                        .push(avm_contract_sdk::EventReadEntry {
                            outbound_index: index as u32,
                            reads: vec![avm_contract_sdk::InternalEventReadRequest {
                                source: common::avm(source),
                                event_class: EVENT_CLASS,
                            }],
                        });
                }
            }
            output
        };
        return Ok(output);
    }
    if m == method::BOOSTS_BUY {
        buy(input, &mut out, &mut s)?;
        return Ok(finish(out, &s));
    }
    if m == method::BOOSTS_PAID {
        if paid(input, &mut out, &mut s, work.as_mut())? {
            return finish_credit(input, out, &s, voting, work, vote_settlement);
        }
        // A diagnostic for unavailable mining must not normalize any raw
        // persisted work, purchase or vote records, nor roll old epochs.
        let update = match input.required_state_output_mode {
            StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
        };
        return Ok(out.finish_update(update));
    }
    let now = now(input);
    let simple_counts = m == method::BOOSTS_COUNTS
        // Full-replace must retain the existing decoder's vote restoration
        // normalization. Patch mode deliberately leaves its raw tail intact.
        && (input.required_state_output_mode == StateOutputMode::DataPatchList || !has_voting_wire)
        && work.as_ref().is_some_and(|w| {
            !w.layout
                .needs_roll(epoch_of(input.context.block_seq_no.into()))
        });
    #[cfg(feature = "provider-eligibility-prototype")]
    let mut count_reads = None;
    #[cfg(feature = "provider-eligibility-prototype")]
    let mut prepared = if m == method::BOOSTS_COUNTS
        && claim_due(
            &s,
            work.as_ref(),
            epoch_of(input.context.block_seq_no.into()),
        ) {
        let reads = input.internal_event_reads();
        let proof = reads.as_ref().map_or_else(
            |_| PreparedEpochs::default(),
            |r| PreparedEpochs::from_reads(input, s.mining_root, r),
        );
        count_reads = Some(reads);
        Some(proof)
    } else {
        None
    };
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let mut prepared = None;
    roll_work_prepared(input, &mut out, &mut s, work.as_mut(), &mut prepared);
    match m {
        // The wallet's absolute counts (review of 24.11.2026): a signal the
        // runtime did not run is repaired by the next one the Boosts runs.
        method::BOOSTS_COUNTS => {
            let c: BoostsCounts = args(body)?;
            // Counts do not establish membership. The native Wallet stamps
            // its own key; an existing key must match even during migration.
            if s.wallet_key.is_some_and(|key| key != c.wallet_key) {
                return Err(status::UNAUTHORIZED);
            }
            s.offers = c.offers;
            s.deals = c.deals;
            // Fresh provider proof clips idle locally: there is no Root
            // roundtrip to fund. Legacy still pays the actual request/reply;
            // both protect existing claim and membership obligations.
            let funded_idle = !s.migration_pending()
                && c.endpoint != [0; 32]
                && c.earned_to.min(now) > c.earned_from.max(s.credited_through)
                && available(input, &s)
                    >= if cfg!(feature = "provider-eligibility-prototype") {
                        0
                    } else {
                        tee_market_api::BOOSTS_IDLE_FUNDING
                    } + work.as_ref().map_or_else(
                        || keep(&s),
                        |w| {
                            w.claim_reserve(&input.state[1..])
                                + membership_routes_needed(&s) * MEMBERSHIP_ROUTE
                        },
                    );
            #[cfg(feature = "provider-eligibility-prototype")]
            if funded_idle {
                // Both proofs already accompany this report via native reads.
                // Apply the original first positive clip and then the same
                // global Boosts watermark. No asynchronous Root idle request,
                // no pending report and no historical clock substitution.
                let clip = count_reads
                    .get_or_insert_with(|| input.internal_event_reads())
                    .as_ref()
                    .ok()
                    .and_then(|reads| {
                        provider_gate::idle_clip(
                            input,
                            s.mining_root,
                            &c.endpoint,
                            c.earned_from,
                            c.earned_to,
                            reads,
                        )
                        .ok()
                        .flatten()
                    });
                if let Some(clip) = clip {
                    credit(input, &mut out, &mut s, clip);
                }
            }
            #[cfg(not(feature = "provider-eligibility-prototype"))]
            if funded_idle {
                out.send_with_fuel(
                    s.mining_root,
                    method::ROOT_IDLE,
                    common::shell(tee_market_api::ROOT_IDLE_REPLY_FUNDING),
                    tee_market_api::Idle {
                        wallet_key: c.wallet_key,
                        endpoint: c.endpoint,
                        earned_from: c.earned_from,
                        earned_to: c.earned_to,
                        code: input.selected_code_id,
                    }
                    .to_body(),
                    tee_market_api::ROOT_IDLE_FUEL,
                );
                s.paid_out +=
                    tee_market_api::ROOT_IDLE_REPLY_FUNDING + tee_market_api::ROOT_IDLE_ROUTE;
            }
            let me = addr(input.destination);
            counters(&mut out, me, &s);
            // Only an explicitly empty earned interval; never a decision
            // inferred from a watermark changed by this execution.
            if simple_counts && (c.endpoint == [0; 32] || c.earned_to.min(now) <= c.earned_from) {
                return Ok(finish_counts_only(input, out, &s));
            }
        }
        // TVM `getReward`: only the epoch roll below; harmless at any time.
        method::BOOSTS_GET_REWARD => {
            empty_body(body)?;
        }
        method::BOOSTS_WITHDRAW => withdraw(input, &mut out, &mut s, body, nonce)?,
        method::BOOSTS_VOTE_RECLAIM => vote_reclaim(input, &mut out, &mut s)?,
        _ => return Err(status::MALFORMED),
    }
    if !s.migration_pending() && m != method::BOOSTS_COUNTS {
        sync(input, &mut out, &mut s, false, 0)?;
    }
    finish_credit(input, out, &s, voting, work, vote_settlement)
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
// The measured large callback input reaches the 4-MiB account-state limit;
// the ABI arena also needs its message header and small patch output.
avm_contract_sdk::export_message_contract!(Boosts, arena_bytes = 4_456_448);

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
        r.bytes(16)?;
        for _ in 0..2 {
            let count: u16 = r.get()?;
            if count & WORK_CODE != 0 {
                r.bytes(32)?;
            }
            if count & WORK_PROVIDER == 0 {
                return Err(DecodeError::Invalid);
            }
            r.bytes(usize::from(count & !(WORK_PROVIDER | WORK_CODE)) * 49)?;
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
    if !s.voting_custody_ready() {
        return Err(status::NOT_READY);
    }
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(status::UNAUTHORIZED);
    };
    args.request_id = message.created_lt;
    if args.request_id == 0
        || args.request_id == method::ROOT_LEVEL_TRANSITION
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
    #[cfg(feature = "provider-eligibility-prototype")]
    let (root_fuel, root_route) = (
        tee_market_api::provider_funding::PROPOSE_RECEIVER_FUEL,
        tee_market_api::provider_funding::PROPOSE_ROUTE,
    );
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let (root_fuel, root_route) = (MINING_FUEL, BOOSTS_ROUTE);
    let transfer = business_funding
        .checked_sub(root_route + CALLBACK_FEE)
        .ok_or(status::NOT_COVERED)?;
    let required = business_funding
        .checked_add(keep(s))
        .ok_or(status::NOT_COVERED)?;
    if transfer < tee_market_api::PROPOSAL_CREATION_ATTACHMENT || available(input, s) < required {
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
        root_fuel,
        args.request_id,
    );
    s.paid_out += business_funding;
    Ok(())
}

// Local opt-in only, not a production authority cutover.
#[cfg(feature = "provider-eligibility-prototype")]
mod provider_gate;

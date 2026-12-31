//! NACKL tap and voting protocols.
use crate::{Address, Decode, DecodeError, Encode, Hash, Ids, Reader};
use alloc::vec::Vec;

pub const REWARD_LEVELS: usize = 73;
pub use crate::mamaboard::MAMABOARD_LEVELS;
pub const MAMABOARD_VECTOR_SIZE: usize = 200;
pub const REWARD_EPOCH_BLOCKS: u64 = 1_000;
pub const MINER_REWARD_DELAY: u64 = 6_000;
pub const MINING_DUR_TAP: u128 = 330;
pub const NACKL_CURRENCY_ID: u32 = 1;
/// TVM `_min_reward_period` and `_reward_period` initial values.
pub const MIN_REWARD_PERIOD: u32 = 520_000;
/// At most this many portions of one epoch: a Boosts records no more per
/// epoch, and one `tap_reward` carries them all (49 compact or 57 legacy
/// bytes each, well below the 65,536-byte body limit).
pub const MAX_CLAIM_PORTIONS: usize = 1_024;

/// One paid portion `(epoch, level, g)`.
///
/// `amount` is the SHELL `u128` paid; the root narrows it with `as u64` in a
/// claim, exactly like TVM `CALCMINERREWARD` narrows its `uint128` `tap`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tap {
    pub epoch: u64,
    pub level: u8,
    pub amount: u128,
    /// G10 provider id of the work.
    pub provider: [u8; 32],
}
impl Encode for Tap {
    fn encode(&self, o: &mut Vec<u8>) {
        self.epoch.encode(o);
        self.level.encode(o);
        self.amount.encode(o);
        self.provider.encode(o);
    }
}
impl Decode for Tap {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Tap::read(r)
    }
}
impl Tap {
    /// Serialized bytes of a portion with its provider id.
    pub const LEN: usize = 8 + 1 + 16 + 32;

    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let x = Self {
            epoch: r.get()?,
            level: r.get()?,
            amount: r.get()?,
            provider: r.get()?,
        };
        if x.level as usize >= MAMABOARD_LEVELS
            || x.amount == 0
            || !x.epoch.is_multiple_of(REWARD_EPOCH_BLOCKS)
        {
            return Err(DecodeError::Invalid);
        }
        Ok(x)
    }
}

/// `mining_root.tap_reward`: up to `MAX_CLAIM_PORTIONS` portions of one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapReward {
    pub epoch: u64,
    pub wallet_key: [u8; 32],
    pub portions: Vec<Tap>,
    /// The Boosts `selected_code_id` that recorded all these portions; zero
    /// when unknown or mixed (B §5).
    pub code: [u8; 32],
}
impl TapReward {
    /// A legacy count is at most 1024. Its high bit marks compact v1, which
    /// inherits the same epoch for every original ordered portion.
    pub const COMPACT_V1: u16 = 0x8000;
    pub const COMPACT_ROW_LEN: usize = 1 + 16 + 32;

    /// Start the one ABI bytes value. Callers append exactly `count` canonical
    /// compact rows, then the recording code. Intended for checked persisted
    /// work; the receiver independently validates every field and exact length.
    pub fn compact_body_header(epoch: u64, wallet_key: Hash, count: usize) -> Option<Vec<u8>> {
        if count == 0 || count > MAX_CLAIM_PORTIONS {
            return None;
        }
        let payload_len = 8 + 32 + 2 + count * Self::COMPACT_ROW_LEN + 32;
        let mut body = Vec::with_capacity(4 + payload_len);
        (payload_len as u32).encode(&mut body);
        epoch.encode(&mut body);
        wallet_key.encode(&mut body);
        ((count as u16) | Self::COMPACT_V1).encode(&mut body);
        Some(body)
    }
}
impl Encode for TapReward {
    fn encode(&self, o: &mut Vec<u8>) {
        self.epoch.encode(o);
        self.wallet_key.encode(o);
        (self.portions.len() as u16).encode(o);
        for p in &self.portions {
            p.encode(o)
        }
        self.code.encode(o)
    }
}
impl Decode for TapReward {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let epoch: u64 = r.get()?;
        let wallet_key = r.get()?;
        let wire_count: u16 = r.get()?;
        let compact = wire_count & Self::COMPACT_V1 != 0;
        let n = wire_count & !Self::COMPACT_V1;
        if n == 0 || usize::from(n) > MAX_CLAIM_PORTIONS {
            return Err(DecodeError::Invalid);
        }
        let row_len = if compact {
            Self::COMPACT_ROW_LEN
        } else {
            Tap::LEN
        };
        if r.remaining() != usize::from(n) * row_len + 32 {
            return Err(DecodeError::Invalid);
        }
        let mut portions = Vec::with_capacity(usize::from(n));
        if compact {
            if !epoch.is_multiple_of(REWARD_EPOCH_BLOCKS) {
                return Err(DecodeError::Invalid);
            }
            for _ in 0..n {
                let p = Tap {
                    epoch,
                    level: r.get()?,
                    amount: r.get()?,
                    provider: r.get()?,
                };
                if usize::from(p.level) >= MAMABOARD_LEVELS || p.amount == 0 {
                    return Err(DecodeError::Invalid);
                }
                portions.push(p);
            }
        } else {
            for _ in 0..n {
                portions.push(Tap::read(r)?);
            }
        }
        Ok(Self {
            epoch,
            wallet_key,
            portions,
            code: r.get()?,
        })
    }
}

/// `boosts.nackl`: the root pays the NACKL of one reward request.
///
/// Sent only when the root still holds the epoch's history and the reward is
/// positive (TVM `tapReward` → `popitGame.transfer`); there is no reply
/// otherwise, and Boosts keeps no pending request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NacklReply {
    pub epoch: u64,
    pub portions: u16,
}
impl Encode for NacklReply {
    fn encode(&self, o: &mut Vec<u8>) {
        self.epoch.encode(o);
        self.portions.encode(o);
    }
}
impl Decode for NacklReply {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            epoch: r.get()?,
            portions: r.get()?,
        })
    }
}

/// TVM `MobileVerifiersContractGameRoot` reward state, set by the multisig as
/// TVM `setConfig` plus `_networkStart`, which TVM takes from its constructor
/// block and the AVM root cannot know. Times are Unix seconds (TVM `uint32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewardConfig {
    pub reward_sum: u128,
    pub reward_adjustment: u128,
    pub reward_period: u32,
    pub min_reward_period: u32,
    pub reward_last_time: u32,
    pub calc_reward_num: u32,
    pub network_start: u32,
}
impl RewardConfig {
    pub const BYTES: usize = 2 * 16 + 5 * 4;
    /// The TVM constructor state with `reward_adjustment = 0`, started `now`.
    pub fn genesis(now: u32) -> Self {
        Self {
            reward_sum: 0,
            reward_adjustment: 0,
            reward_period: MIN_REWARD_PERIOD,
            min_reward_period: MIN_REWARD_PERIOD,
            reward_last_time: now,
            calc_reward_num: 0,
            network_start: now,
        }
    }
}
impl Encode for RewardConfig {
    fn encode(&self, o: &mut Vec<u8>) {
        self.reward_sum.encode(o);
        self.reward_adjustment.encode(o);
        self.reward_period.encode(o);
        self.min_reward_period.encode(o);
        self.reward_last_time.encode(o);
        self.calc_reward_num.encode(o);
        self.network_start.encode(o);
    }
}
impl Decode for RewardConfig {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            reward_sum: r.get()?,
            reward_adjustment: r.get()?,
            reward_period: r.get()?,
            min_reward_period: r.get()?,
            reward_last_time: r.get()?,
            calc_reward_num: r.get()?,
            network_start: r.get()?,
        })
    }
}

/// `mining_root.get_tap` from a canonical Boosts.
///
/// TVM `getTap` takes a `uint64` tap and adds it to a `uint64` level total;
/// the root refuses with `full` when `amount` or the new total exceeds
/// `u64::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapInput {
    pub amount: u128,
    pub epoch: u64,
    pub level: u8,
    pub wallet_key: [u8; 32],
    /// G10 provider id of the work (B §5 mining eligibility).
    pub provider: [u8; 32],
    /// The sending Boosts' `selected_code_id` (B §5).
    pub code: [u8; 32],
}
impl Encode for TapInput {
    fn encode(&self, o: &mut Vec<u8>) {
        self.amount.encode(o);
        self.epoch.encode(o);
        self.level.encode(o);
        self.wallet_key.encode(o);
        self.provider.encode(o);
        self.code.encode(o)
    }
}
impl Decode for TapInput {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let amount = r.get()?;
        let epoch = r.get()?;
        let level = r.get()?;
        let wallet_key = r.get()?;
        Ok(Self {
            amount,
            epoch,
            level,
            wallet_key,
            provider: r.get()?,
            code: r.get()?,
        })
    }
}

/// `mining_root.level_transition`: the Boosts moves its member count from
/// `old_level` to `new_level`; `join` first counts it into level zero. Every
/// Boosts sends each change exactly once, so the root keeps no per-Boosts list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelUpdate {
    pub unlocked: u128,
    pub wallet_key: [u8; 32],
    pub join: bool,
    pub old_level: u8,
    pub new_level: u8,
    /// NACKL recognized when a new Boosts activates a migration.
    pub imported: u128,
}
impl Encode for LevelUpdate {
    fn encode(&self, o: &mut Vec<u8>) {
        self.wallet_key.encode(o);
        self.join.encode(o);
        self.old_level.encode(o);
        self.new_level.encode(o);
        self.unlocked.encode(o);
        if self.imported != 0 {
            self.imported.encode(o);
        }
    }
}
impl LevelUpdate {
    fn decode_wire(r: &mut Reader<'_>, versioned: bool) -> Result<Self, DecodeError> {
        let x = Self {
            wallet_key: r.get()?,
            join: r.get()?,
            old_level: r.get()?,
            new_level: r.get()?,
            unlocked: r.get()?,
            imported: if r.is_empty() { 0 } else { r.get()? },
        };
        if x.old_level as usize >= MAMABOARD_LEVELS || x.new_level as usize >= MAMABOARD_LEVELS {
            return Err(DecodeError::Invalid);
        }
        // Historic imports joined during activation. A versioned update may
        // import after its separate constructor join, still only from level
        // zero and never in the same delta as a withdrawal.
        if x.imported != 0 && ((!x.join && !versioned) || x.old_level != 0 || x.unlocked != 0) {
            return Err(DecodeError::Invalid);
        }
        Ok(x)
    }
}
impl Decode for LevelUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode_wire(r, false)
    }
}

/// `boosts.buy`: the wallet replaces `wallet_key` with its K1 salt.
/// `levels` is an exact number of consecutive guaranteed purchases.
/// `expected_level` and `expected_generation` identify the installation and
/// the level before the purchase for replay protection across withdrawals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoostsBuyArgs {
    pub wallet_key: [u8; 32],
    pub levels: u8,
    pub expected_level: u8,
    pub expected_generation: u32,
}
impl Encode for BoostsBuyArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.wallet_key.encode(out);
        self.levels.encode(out);
        self.expected_level.encode(out);
        self.expected_generation.encode(out);
    }
}
impl Decode for BoostsBuyArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let b = Self {
            wallet_key: r.get()?,
            levels: r.get()?,
            expected_level: r.get()?,
            expected_generation: r.get()?,
        };
        if b.levels == 0
            || usize::from(b.levels) >= MAMABOARD_LEVELS
            || usize::from(b.expected_level) >= MAMABOARD_LEVELS
        {
            return Err(DecodeError::Invalid);
        }
        Ok(b)
    }
}

/// Seven-day vote period in chain seconds (B §5, owner 2026-12-08).
pub const VOTE_PERIOD_S: u32 = 604_800;
/// Smallest NACKL a vote message adds: 1 NACKL.
pub const MIN_BALLOT: u128 = 1_000_000_000;
/// Nonrefundable creation fee of 1000 SHELL for one proposal contract.
pub const PROPOSAL_CREATION_FEE: u128 = 1_000_000_000_000;
/// Native creation and both ordinary Root→child / child→Boosts startup routes.
pub const PROPOSAL_CREATION_ATTACHMENT: u128 =
    PROPOSAL_CREATION_FEE + crate::INIT_FEE + 2 * crate::MINING_ROUTE;
/// Boosts→Root proposal request and callback, outside the commercial creation fee.
pub const BOOSTS_PROPOSE_ATTACHMENT: u128 =
    PROPOSAL_CREATION_ATTACHMENT + crate::MINING_ROUTE + crate::CALLBACK_FEE;
pub const ACTION_ADMIT: u8 = 1;
pub const ACTION_REMOVE: u8 = 2;
pub const CHOICE_YES: u8 = 1;
pub const CHOICE_NO: u8 = 2;
/// A finalization pays for delivery of the decision on either native route
/// and for the mining root's execution and storage.
pub const VOTE_FINALIZE_FUNDING: u128 =
    2 * crate::ROOT_FEE + crate::ROOT_REPLY + 2 * crate::MINING_ROUTE + 2 * crate::CALLBACK_FEE;
pub const ROOT_ACTIVE_PROPOSALS_EVENT_CLASS: u64 = 0x4207_ef60_8708_f1ea;
pub const MINING_VOTE_OPENED_EVENT_CLASS: u64 = 0xff23_bbc6_82d2_3958;

/// Checked Everscale soft simple majority and its effective total supply.
pub fn proposal_acceptance(supply: u128, yes: u128, no: u128) -> Option<(bool, u128)> {
    let total = supply.max(yes.checked_add(no)?);
    let lhs = yes.checked_mul(10)?;
    let rhs = total.checked_add(no.checked_mul(8)?)?;
    Some((total > 0 && yes > no && lhs >= rhs, total))
}

/// Early approval only: an absolute YES majority of current recognized
/// custody, with the same effective-population floor as the deadline rule.
/// The half comparison avoids multiplying a u128; zero custody never closes.
pub fn proposal_early_acceptance(supply: u128, yes: u128, no: u128) -> Option<bool> {
    let total = supply.max(yes.checked_add(no)?);
    Some(supply != 0 && yes > total / 2)
}

/// One immutable factory publication for all numbered child contracts.
pub const ROOT_VOTE_FACTORY_CLASS: u64 = 0xf292d61a47333b09;

/// The creator's real NACKL becomes this first ballot at deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialBallot {
    pub request_id: u64,
    pub wallet_key: [u8; 32],
    pub choice: u8,
    pub amount: u128,
}
impl Encode for InitialBallot {
    fn encode(&self, out: &mut Vec<u8>) {
        self.request_id.encode(out);
        self.wallet_key.encode(out);
        self.choice.encode(out);
        self.amount.encode(out);
    }
}
impl Decode for InitialBallot {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            request_id: r.get()?,
            wallet_key: r.get()?,
            choice: r.get()?,
            amount: r.get()?,
        })
    }
}

/// Constructor committed to the proposal account's address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningVoteInit {
    pub root_account: Hash,
    pub initial_ballot: Option<InitialBallot>,
    pub ids: Ids,
    pub endpoint: Vec<u8>,
    pub action: u8,
    pub closes_at: u32,
}
impl Encode for MiningVoteInit {
    fn encode(&self, out: &mut Vec<u8>) {
        self.ids.encode(out);
        self.root_account.encode(out);
        self.endpoint.encode(out);
        self.action.encode(out);
        self.closes_at.encode(out);
        self.initial_ballot.encode(out);
    }
}
impl Decode for MiningVoteInit {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            ids: r.get()?,
            root_account: r.get()?,
            endpoint: r.get()?,
            action: r.get()?,
            closes_at: r.get()?,
            initial_ballot: r.get()?,
        })
    }
}

/// The mining root authorizes the proposal in its own DApp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalAddress {
    pub id: u64,
    pub account: Hash,
    pub closes_at: u32,
}
impl Encode for ProposalAddress {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id.encode(out);
        self.account.encode(out);
        self.closes_at.encode(out);
    }
}
impl Decode for ProposalAddress {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            account: r.get()?,
            closes_at: r.get()?,
        })
    }
}

/// The immutable proposal's only result sent to its mining root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningVoteDecision {
    pub terms: MiningVoteInit,
    pub id: u64,
    pub accepted: bool,
    pub yes: u128,
    pub no: u128,
    pub supply: u128,
}
impl Encode for MiningVoteDecision {
    fn encode(&self, out: &mut Vec<u8>) {
        self.terms.encode(out);
        self.id.encode(out);
        self.accepted.encode(out);
        self.yes.encode(out);
        self.no.encode(out);
        self.supply.encode(out);
    }
}
impl Decode for MiningVoteDecision {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            terms: r.get()?,
            id: r.get()?,
            accepted: r.get()?,
            yes: r.get()?,
            no: r.get()?,
            supply: r.get()?,
        })
    }
}

/// `mining_root.propose{endpoint, action}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Propose {
    pub amount: u128,
    pub request_id: u64,
    pub choice: u8,
    pub wallet_key: [u8; 32],
    pub endpoint: Vec<u8>,
    pub action: u8,
}
impl Encode for Propose {
    fn encode(&self, o: &mut Vec<u8>) {
        self.endpoint.encode(o);
        self.action.encode(o);
        self.choice.encode(o);
        self.wallet_key.encode(o);
        self.amount.encode(o);
        self.request_id.encode(o);
    }
}
impl Decode for Propose {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            endpoint: r.get()?,
            action: r.get()?,
            choice: r.get()?,
            wallet_key: r.get()?,
            amount: r.get()?,
            request_id: r.get()?,
        })
    }
}

/// Authenticated Wallet-to-Boosts proposal. The Wallet records the owner's
/// SHELL attachment before adding any accrued Boosts rent. Root still receives
/// the ordinary Propose payload; this amount is not a Root accounting field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundedPropose {
    pub proposal: Propose,
    pub business_funding: u128,
}
impl Encode for FundedPropose {
    fn encode(&self, o: &mut Vec<u8>) {
        self.proposal.encode(o);
        self.business_funding.encode(o);
    }
}
impl Decode for FundedPropose {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            proposal: r.get()?,
            business_funding: r.get()?,
        })
    }
}

/// The child binds the initial committed lock to the actual opening request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialVote {
    pub request_id: u64,
    pub vote: BoostsVote,
}
impl Encode for InitialVote {
    fn encode(&self, o: &mut Vec<u8>) {
        self.request_id.encode(o);
        self.vote.encode(o);
    }
}
impl Decode for InitialVote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            request_id: r.get()?,
            vote: r.get()?,
        })
    }
}

/// `mining_vote.vote{id, choice, wallet_key, locked}` from the canonical
/// Boosts of `wallet_key`; the weight is the attached NACKL, `locked` of it
/// from the Boosts' lock. The proposal answers with `boosts.vote_result` and
/// keeps only the proposal's totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    pub id: u64,
    pub choice: u8,
    pub wallet_key: [u8; 32],
    pub locked: u128,
}
impl Encode for Vote {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.choice.encode(o);
        self.wallet_key.encode(o);
        self.locked.encode(o)
    }
}
impl Decode for Vote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            choice: r.get()?,
            wallet_key: r.get()?,
            locked: r.get()?,
        })
    }
}

/// `mining_vote.reclaim{id, wallet_key, choice, locked, amount}` from the
/// canonical Boosts of `wallet_key` after the proposal closes: one record it
/// committed to `id`. The proposal answers with `boosts.reclaim_result`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reclaim {
    pub id: u64,
    pub wallet_key: [u8; 32],
    pub choice: u8,
    pub locked: u128,
    pub amount: u128,
}
impl Encode for Reclaim {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.wallet_key.encode(o);
        self.choice.encode(o);
        self.locked.encode(o);
        self.amount.encode(o)
    }
}
impl Decode for Reclaim {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            wallet_key: r.get()?,
            choice: r.get()?,
            locked: r.get()?,
            amount: r.get()?,
        })
    }
}

/// The proposal's answer to a vote (`boosts.vote_result`) or a reclaim
/// (`boosts.reclaim_result`): it repeats the request's record. An accepted
/// vote and a refused reclaim carry no NACKL; a refused vote and an accepted
/// reclaim carry `amount` of NACKL back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteResult {
    pub id: u64,
    pub choice: u8,
    pub locked: u128,
    pub amount: u128,
    pub accepted: bool,
}
impl Encode for VoteResult {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.choice.encode(o);
        self.locked.encode(o);
        self.amount.encode(o);
        self.accepted.encode(o)
    }
}
impl Decode for VoteResult {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            choice: r.get()?,
            locked: r.get()?,
            amount: r.get()?,
            accepted: r.get()?,
        })
    }
}

/// The owner's vote through the wallet: `amount` of the lock plus the NACKL
/// attached to the call. The native reads bind `proposal` to the root and ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoostsVote {
    pub id: u64,
    pub proposal: Address,
    pub choice: u8,
    pub amount: u128,
    pub wallet_key: [u8; 32],
}
impl Encode for BoostsVote {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.proposal.encode(o);
        self.choice.encode(o);
        self.amount.encode(o);
        self.wallet_key.encode(o)
    }
}
impl Decode for BoostsVote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            proposal: r.get()?,
            choice: r.get()?,
            amount: r.get()?,
            wallet_key: r.get()?,
        })
    }
}

/// The owner's `boosts.vote_reclaim{id, wallet_key}` through the wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoostsVoteReclaim {
    pub id: u64,
    pub wallet_key: [u8; 32],
}
impl Encode for BoostsVoteReclaim {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.wallet_key.encode(o)
    }
}
impl Decode for BoostsVoteReclaim {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            wallet_key: r.get()?,
        })
    }
}

/// `mining_root.idle{wallet_key, endpoint, earned_from, earned_to}`: a
/// Boosts' idle interval earned by one renewed offer, for the root to clip to
/// the endpoint's eligible chain time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Idle {
    pub wallet_key: [u8; 32],
    pub endpoint: [u8; 32],
    pub earned_from: u64,
    pub earned_to: u64,
    /// The sending Boosts' `selected_code_id` (B §5).
    pub code: [u8; 32],
}
impl Encode for Idle {
    fn encode(&self, o: &mut Vec<u8>) {
        self.wallet_key.encode(o);
        self.endpoint.encode(o);
        self.earned_from.encode(o);
        self.earned_to.encode(o);
        self.code.encode(o)
    }
}
impl Decode for Idle {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            wallet_key: r.get()?,
            endpoint: r.get()?,
            earned_from: r.get()?,
            earned_to: r.get()?,
            code: r.get()?,
        })
    }
}

/// `mining_root.set_boosts_codes`: the Boosts `selected_code_id`s whose
/// work, rewards and idle seconds the root accepts (B §5), set by the GOSH
/// multisig.
pub const MAX_BOOSTS_CODES: usize = 2;
/// The code a Boosts reports for an epoch whose work it recorded under more
/// than one `selected_code_id`; the root never accepts it.
pub const MIXED_BOOSTS_CODE: [u8; 32] = [0xff; 32];

/// `boosts.idle_credit{earned_from, earned_to}`: the eligible part of an idle
/// interval the root answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleCredit {
    pub earned_from: u64,
    pub earned_to: u64,
}
impl Encode for IdleCredit {
    fn encode(&self, o: &mut Vec<u8>) {
        self.earned_from.encode(o);
        self.earned_to.encode(o)
    }
}
impl Decode for IdleCredit {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            earned_from: r.get()?,
            earned_to: r.get()?,
        })
    }
}

/// AVM event class of [`crate::event::ROOT_ELIGIBILITY`]: the root keeps
/// its last eligibility changes in this internal event ring (B §5).
pub const ELIGIBILITY_EVENT_CLASS: u64 = 0x817e_f8b7_0a62_ef84;
/// The most eligibility windows one `book.eligibility_page` carries.
pub const ELIGIBILITY_PAGE: u32 = 64;

/// `mining_root.eligibility_list{model_hash, model_name, flags}`: the canonical Book of
/// hash-bound `model_name`/`flags` forwards a `book.eligibility_sync` payment for the
/// root's whole eligibility list (B §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EligibilityList {
    pub model_hash: [u8; 32],
    pub model_name: crate::ModelName,
    pub flags: u64,
}
impl Encode for EligibilityList {
    fn encode(&self, o: &mut Vec<u8>) {
        self.model_hash.encode(o);
        self.model_name.encode(o);
        self.flags.encode(o)
    }
}
impl Decode for EligibilityList {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            model_hash: r.get()?,
            model_name: r.get()?,
            flags: r.get()?,
        })
    }
}

/// An endpoint's eligibility window: from `admitted_epoch` until
/// `removed_epoch` (`u64::MAX` when not removed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EligibilityWindow {
    pub endpoint: [u8; 32],
    pub admitted_epoch: u64,
    pub removed_epoch: u64,
}
impl EligibilityWindow {
    pub fn eligible(&self, epoch: u64) -> bool {
        self.admitted_epoch <= epoch && epoch < self.removed_epoch
    }
}
impl Encode for EligibilityWindow {
    fn encode(&self, o: &mut Vec<u8>) {
        self.endpoint.encode(o);
        self.admitted_epoch.encode(o);
        self.removed_epoch.encode(o)
    }
}
impl Decode for EligibilityWindow {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            endpoint: r.get()?,
            admitted_epoch: r.get()?,
            removed_epoch: r.get()?,
        })
    }
}

/// `book.eligibility_page{seq, start, more, windows}` from the root: the
/// windows from index `start` of its list as of change `seq`, oldest first;
/// `more` when the list goes on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EligibilityPage {
    pub seq: u64,
    pub start: u32,
    pub more: bool,
    pub windows: Vec<EligibilityWindow>,
}
impl Encode for EligibilityPage {
    fn encode(&self, o: &mut Vec<u8>) {
        self.seq.encode(o);
        self.start.encode(o);
        self.more.encode(o);
        self.windows.encode(o)
    }
}
impl Decode for EligibilityPage {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            seq: r.get()?,
            start: r.get()?,
            more: r.get()?,
            windows: r.get()?,
        })
    }
}

/// Root's authenticated answer to a closed proposal's population request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VotePopulation {
    pub id: u64,
    pub locked: u128,
}
impl Encode for VotePopulation {
    fn encode(&self, o: &mut Vec<u8>) {
        self.id.encode(o);
        self.locked.encode(o);
    }
}
impl Decode for VotePopulation {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            id: r.get()?,
            locked: r.get()?,
        })
    }
}

/// Epoch-aware level update on the existing opaque-bytes method. Its trailing
/// marker makes the two canonical payload widths disjoint from the legacy
/// 51/67-byte LevelUpdate decoder; an old Root refuses before changing counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochLevelUpdate(pub LevelUpdate);
impl Encode for EpochLevelUpdate {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
        1u8.encode(out);
    }
}
impl Decode for EpochLevelUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let raw = r.bytes(r.remaining())?;
        let (version, payload) = raw.split_last().ok_or(DecodeError::Invalid)?;
        if *version != 1 || !matches!(payload.len(), 51 | 67) {
            return Err(DecodeError::Invalid);
        }
        let mut reader = Reader::new(payload);
        let update = LevelUpdate::decode_wire(&mut reader, true)?;
        if !reader.is_empty() {
            return Err(DecodeError::Trailing);
        }
        if (payload.len() == 67) != (update.imported != 0) {
            return Err(DecodeError::Invalid);
        }
        Ok(Self(update))
    }
}

//! Mining-only provider eligibility vote (B §5, `specs/TEE_Boosts_NACKL_Vote.md`).
use alloc::{vec, vec::Vec};
use avm_contract_sdk::*;
use common::{addr, amount_of, args, internal_caller, Out, Result};
use tee_market_api::{
    event, k1, method, status, Decode, DecodeError, EligibilityList, EligibilityPage,
    EligibilityWindow, Encode, Idle, IdleCredit, MiningVoteDecision, MiningVoteInit, Propose,
    Reader, StreamCode, ACTION_ADMIT, ACTION_REMOVE, ELIGIBILITY_EVENT_CLASS, ELIGIBILITY_PAGE,
    MAX_BOOSTS_CODES, NACKL_CURRENCY_ID, PROPOSAL_CREATION_FEE, RECEIVE_BODY, REWARD_EPOCH_BLOCKS,
    SHELL_CURRENCY_ID, VOTE_PERIOD_S,
};

use crate::{block_time, canonical_boosts, current_epoch, math, State};

/// An admission whose epoch the root has not yet seen begin.
pub const PENDING: u32 = u32::MAX;

const PROPOSAL_DEPLOY_FUNDING: u128 =
    PROPOSAL_CREATION_FEE / 2 + tee_market_api::INIT_FEE + tee_market_api::MINING_ROUTE;

/// An accepted Boosts code: its work counts from mining epoch `from_epoch`
/// and its idle seconds from chain time `from_time`, so work the root
/// refused before the code was listed is never paid later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoostsCode {
    pub code: [u8; 32],
    pub from_epoch: u64,
    pub from_time: u32,
}

/// An endpoint's mining eligibility window: from `admitted_epoch` until the
/// optional removal epoch. Idle intervals are clipped by chain time instead:
/// `admitted_at` is the time of the root's first message in the admission
/// epoch (`PENDING` until one arrives), and the removal time is that of its
/// last message before the removal epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub endpoint: [u8; 32],
    pub admitted_epoch: u64,
    pub admitted_at: u32,
    pub removed: Option<(u64, u32)>,
}

/// Only the last issued nonce and the number of open votes. Each child
/// keeps its own terms, tally, custody and completion state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proposals {
    pub next_id: u64,
    pub open: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Votes {
    pub listed: Vec<Listed>,
    pub(crate) proposals: Vec<u8>,
    /// B §5: the Boosts `selected_code_id`s whose work, rewards and idle
    /// seconds the root accepts, set by the GOSH multisig (at most
    /// `MAX_BOOSTS_CODES`). Empty accepts none.
    pub boosts_codes: Vec<BoostsCode>,
}

impl Encode for Listed {
    fn encode(&self, o: &mut Vec<u8>) {
        self.endpoint.encode(o);
        self.admitted_epoch.encode(o);
        self.admitted_at.encode(o);
        self.removed.map(|(e, _)| e).encode(o);
        self.removed.map(|(_, t)| t).encode(o);
    }
}
impl Decode for Listed {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let endpoint = r.get()?;
        let admitted_epoch = r.get()?;
        let admitted_at = r.get()?;
        let epoch: Option<u64> = r.get()?;
        let at: Option<u32> = r.get()?;
        let removed = match (epoch, at) {
            (Some(e), Some(t)) => Some((e, t)),
            (None, None) => None,
            _ => return Err(DecodeError::Invalid),
        };
        Ok(Self {
            endpoint,
            admitted_epoch,
            admitted_at,
            removed,
        })
    }
}
impl Encode for Proposals {
    fn encode(&self, o: &mut Vec<u8>) {
        self.next_id.encode(o);
        self.open.encode(o);
    }
}
impl Decode for Proposals {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            next_id: r.get()?,
            open: r.get()?,
        })
    }
}
impl Encode for Votes {
    fn encode(&self, o: &mut Vec<u8>) {
        self.listed.encode(o);
        (self.proposals.len() as u32).encode(o);
        o.extend_from_slice(&self.proposals);
        if !self.boosts_codes.is_empty() {
            (self.boosts_codes.len() as u8).encode(o);
            for c in &self.boosts_codes {
                c.code.encode(o);
                c.from_epoch.encode(o);
                c.from_time.encode(o);
            }
        }
    }
}
impl Decode for Votes {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let listed = r.get()?;
        let n: u32 = r.get()?;
        let proposals = r.bytes(n as usize)?.to_vec();
        let mut boosts_codes = Vec::new();
        if !r.is_empty() {
            let k: u8 = r.get()?;
            if k == 0 || usize::from(k) > MAX_BOOSTS_CODES {
                return Err(DecodeError::Invalid);
            }
            for _ in 0..k {
                boosts_codes.push(BoostsCode {
                    code: r.get()?,
                    from_epoch: r.get()?,
                    from_time: r.get()?,
                });
            }
        }
        Ok(Self {
            listed,
            proposals,
            boosts_codes,
        })
    }
}

impl Votes {
    pub fn proposals(&self) -> Result<Proposals> {
        if self.proposals.is_empty() {
            return Ok(Proposals::default());
        }
        Proposals::from_bytes(&self.proposals).map_err(|_| status::MALFORMED)
    }

    fn set_proposals(&mut self, proposals: &Proposals) {
        self.proposals = proposals.to_bytes();
    }

    /// The number of eligibility changes so far: each admission adds a
    /// window and each removal closes one, and neither is ever undone.
    pub fn changes(&self) -> u64 {
        self.listed
            .iter()
            .map(|l| 1 + u64::from(l.removed.is_some()))
            .sum()
    }

    /// The endpoint's newest window.
    pub(crate) fn listed(&self, endpoint: &[u8; 32]) -> Option<&Listed> {
        self.listed.iter().rev().find(|l| l.endpoint == *endpoint)
    }

    /// Every window of the endpoint, oldest first: a re-admission after a
    /// removal adds a window and keeps the earlier ones, whose work is
    /// still claimable.
    fn windows<'a>(&'a self, endpoint: &'a [u8; 32]) -> impl Iterator<Item = &'a Listed> {
        self.listed.iter().filter(move |l| l.endpoint == *endpoint)
    }

    /// B §5: whether work a Boosts recorded with `code` for `epoch` counts.
    pub fn accepts(&self, code: &[u8; 32], epoch: u64) -> bool {
        if *code == [0; 32] {
            return false;
        }
        self.boosts_code(code)
            .is_some_and(|c| epoch >= c.from_epoch)
    }

    pub(crate) fn boosts_code(&self, code: &[u8; 32]) -> Option<&BoostsCode> {
        self.boosts_codes.iter().find(|c| c.code == *code)
    }

    /// Whether `endpoint` is eligible for mining epoch `epoch`.
    pub fn eligible(&self, endpoint: &[u8; 32], epoch: u64) -> bool {
        self.windows(endpoint).any(|l| {
            l.admitted_epoch <= epoch && l.removed.is_none_or(|(removed, _)| epoch < removed)
        })
    }

    /// B §5: an accepted change takes effect from the first block of the next
    /// 1000-block epoch, and no contract can read that block's time. Every
    /// root message witnesses its own block: the first one at or after an
    /// admission epoch fixes the admission time, and each one before a
    /// removal epoch moves the removal time up to it. Both err only toward
    /// less idle credit, by at most the gap between root messages around the
    /// boundary, and assume no conversion of blocks into seconds.
    pub fn witness(&mut self, seq: u64, now: u32) {
        for l in &mut self.listed {
            if l.admitted_at == PENDING && seq >= l.admitted_epoch {
                l.admitted_at = now;
            }
            if let Some((epoch, at)) = &mut l.removed {
                if seq < *epoch {
                    *at = (*at).max(now);
                }
            }
        }
    }

    fn currently_listed(&self, endpoint: &[u8; 32]) -> bool {
        self.listed(endpoint).is_some_and(|l| l.removed.is_none())
    }
}

/// T from the emission curve at the proposal's fixed closing time.
pub fn supply_at(network_start: u32, closes_at: u32) -> u128 {
    if closes_at <= network_start {
        return 0;
    }
    math::circulating(u128::from(closes_at - network_start))
}

fn endpoint_hash(endpoint: &[u8]) -> [u8; 32] {
    common::crypto::sha256(endpoint)
}

/// A holder's attached NACKL proves eligibility to open the proposal.
pub fn propose(
    state: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    code: &StreamCode,
) -> Result<()> {
    let proposer = internal_caller(input, status::UNAUTHORIZED)?;
    let call: Propose = args(input.message.body())?;
    let extra = input.message.extra();
    if extra
        .iter()
        .any(|c| !matches!(c.currency_id, NACKL_CURRENCY_ID | SHELL_CURRENCY_ID))
    {
        return Err(status::MALFORMED);
    }
    let proof = amount_of(extra, NACKL_CURRENCY_ID);
    if proof == 0
        || proof > state.total_locked
        || !canonical_boosts(state, proposer, &call.wallet_key)
        || proof != call.amount
        || call.request_id == 0
    {
        return Err(status::UNAUTHORIZED);
    }
    if !tee_market_api::canonical_endpoint(&call.endpoint)
        || !matches!(
            call.choice,
            tee_market_api::CHOICE_YES | tee_market_api::CHOICE_NO
        )
    {
        return Err(status::MALFORMED);
    }
    let surplus = amount_of(extra, SHELL_CURRENCY_ID)
        .checked_sub(tee_market_api::PROPOSAL_CREATION_ATTACHMENT)
        .ok_or(status::NOT_COVERED)?;

    // A real surplus refund funds its own native delivery separately; never
    // deduct this route from the fixed commercial fee or NACKL custody.
    let surplus = if surplus != 0 {
        surplus
            .checked_sub(tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE)
            .filter(|&value| value != 0)
            .ok_or(status::NOT_COVERED)?
    } else {
        0
    };
    let mut proposals = state.votes.proposals()?;
    let hash = endpoint_hash(&call.endpoint);
    let listed = state.votes.currently_listed(&hash);
    #[cfg(feature = "provider-eligibility-prototype")]
    let listed = if crate::provider_mode(input, state) {
        crate::provider_journal::read_admission(input, &hash)?
            .is_some_and(|history| history.latest_admitted())
    } else {
        listed
    };
    match call.action {
        ACTION_ADMIT if !listed => {}
        ACTION_REMOVE if listed => {}
        _ => return Err(status::MALFORMED),
    }
    let closes_at = block_time(input)
        .checked_add(VOTE_PERIOD_S)
        .ok_or(status::MALFORMED)?;
    let id = proposals.next_id.checked_add(1).ok_or(status::FULL)?;
    proposals.next_id = id;
    proposals.open = proposals.open.checked_add(1).ok_or(status::FULL)?;
    let init = MiningVoteInit {
        root_account: state.shared.root_account,
        initial_ballot: Some(tee_market_api::InitialBallot {
            request_id: call.request_id,
            wallet_key: call.wallet_key,
            choice: call.choice,
            amount: proof,
        }),
        ids: state.shared.ids,
        endpoint: call.endpoint,
        action: call.action,
        closes_at,
    };
    let root = addr(input.destination);
    let proposal = k1::mining_vote(&root, &code.package_id, id, &init);
    let envelope = k1::deploy_envelope(
        code,
        &root.account_id(),
        &id.to_le_bytes(),
        &init.to_bytes(),
    );

    state.votes.set_proposals(&proposals);
    // Native creation and delivery funding is paid separately; each account
    // retains its original half of the commercial creation fee.
    out.send_with_fuel(
        proposal,
        code.deploy_method,
        vec![
            CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: proof,
            },
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: PROPOSAL_DEPLOY_FUNDING,
            },
        ],
        envelope,
        tee_market_api::MINING_FUEL,
    );
    out.event(
        event::ROOT_PROPOSAL,
        &[root],
        &[
            ("action", EventValue::U64(init.action.into())),
            ("closes_at", EventValue::U64(closes_at.into())),
            ("endpoint", EventValue::Data(init.endpoint)),
            ("id", EventValue::U64(id)),
            ("proposal", EventValue::Address(common::avm(proposal))),
        ],
    );
    if surplus > 0 {
        out.send_with_fuel(
            k1::wallet(&state.shared, &call.wallet_key),
            method::RECEIVE,
            common::shell(surplus),
            RECEIVE_BODY.to_vec(),
            tee_market_api::WALLET_SIMPLE_RECEIVE_FUEL,
        );
    }
    Ok(())
}

pub fn population(state: &State, input: &MessageInput<'_>) -> Result<Vec<u8>> {
    common::shell_only(input.message.extra())?;
    let child = internal_caller(input, status::UNAUTHORIZED)?;
    let request: MiningVoteDecision = args(input.message.body())?;
    let terms = &request.terms;
    let proposals = state.votes.proposals()?;
    if request.id == 0
        || request.id > proposals.next_id
        || terms.ids != state.shared.ids
        || terms.root_account != state.shared.root_account
        || terms.closes_at > block_time(input)
        || child
            != k1::mining_vote(
                &addr(input.destination),
                &state.vote_code.package_id,
                request.id,
                terms,
            )
    {
        return Err(status::UNAUTHORIZED);
    }
    if !input.message.has_callback_request() {
        return Err(status::MALFORMED);
    }
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID)
        < tee_market_api::ROOT_FEE + tee_market_api::ROOT_REPLY
    {
        return Err(status::NOT_COVERED);
    }
    Ok(tee_market_api::VotePopulation {
        id: request.id,
        locked: state.total_locked,
    }
    .to_body())
}

pub fn apply_decision(state: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    apply_decision_inner(state, out, input, false).map(|_| ())
}

/// The early path's result is authoritative only at the Root transaction
/// that applies it. The child's ring snapshot is an advisory precheck.
#[cfg(feature = "provider-eligibility-prototype")]
pub fn apply_early_decision(
    state: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
) -> Result<Vec<u8>> {
    let (id, locked) = apply_decision_inner(state, out, input, true)?;
    Ok(tee_market_api::VotePopulation { id, locked }.to_body())
}

fn apply_decision_inner(
    state: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    early: bool,
) -> Result<(u64, u128)> {
    let child = internal_caller(input, status::UNAUTHORIZED)?;
    let mut decision: MiningVoteDecision = args(input.message.body())?;
    let root = addr(input.destination);
    let mut proposals = state.votes.proposals()?;
    let terms = &decision.terms;
    if decision.id == 0
        || decision.id > proposals.next_id
        || terms.ids != state.shared.ids
        || terms.root_account != state.shared.root_account
        || child != k1::mining_vote(&root, &state.vote_code.package_id, decision.id, terms)
        || (!early && terms.closes_at > block_time(input))
    {
        return Err(status::UNAUTHORIZED);
    }
    let locked = state.total_locked;
    if early {
        // A delayed early request cannot change the normal deadline rule.
        if block_time(input) >= terms.closes_at {
            return Err(status::NOT_READY);
        }
        if !decision.accepted || !input.message.has_callback_request() {
            return Err(status::MALFORMED);
        }
        if !tee_market_api::proposal_early_acceptance(decision.supply, decision.yes, decision.no)
            .ok_or(status::FULL)?
            || !tee_market_api::proposal_early_acceptance(locked, decision.yes, decision.no)
                .ok_or(status::FULL)?
        {
            return Err(status::NOT_READY);
        }
        // The published result and native acknowledgement are based on the
        // current actual custody, not the snapshot carried by the child.
        decision.supply = locked.max(decision.yes.checked_add(decision.no).ok_or(status::FULL)?);
    }
    let endpoint = endpoint_hash(&terms.endpoint);
    // The authenticated immutable child sends its result once. Native replay
    // protection covers delivery; Root keeps no parallel per-proposal receipt.
    proposals.open = proposals.open.checked_sub(1).ok_or(status::MALFORMED)?;
    state.votes.set_proposals(&proposals);

    out.event(
        event::ROOT_DECIDED,
        &[root],
        &[
            ("accepted", EventValue::U64(decision.accepted.into())),
            ("id", EventValue::U64(decision.id)),
            ("no", EventValue::U128(decision.no)),
            ("supply", EventValue::U128(decision.supply)),
            ("yes", EventValue::U128(decision.yes)),
        ],
    );

    // Fresh event-authority Root retains only open proposal/custody and
    // pending native delivery records. The provider publishes the actual
    // transition; there is no second permanent list or Root witness.
    #[cfg(feature = "provider-eligibility-prototype")]
    if crate::provider_mode(input, state) {
        return Ok((decision.id, locked));
    }

    if decision.accepted
        && match terms.action {
            ACTION_ADMIT => !state.votes.currently_listed(&endpoint),
            ACTION_REMOVE => state.votes.currently_listed(&endpoint),
            _ => return Err(status::MALFORMED),
        }
    {
        let epoch = current_epoch(input.context.block_seq_no.into()) + REWARD_EPOCH_BLOCKS;
        let changed = match terms.action {
            ACTION_ADMIT => {
                let listed = Listed {
                    endpoint,
                    admitted_epoch: epoch,
                    admitted_at: PENDING,
                    removed: None,
                };
                let changed = window(&listed);
                state.votes.listed.push(listed);
                changed
            }
            ACTION_REMOVE => {
                let listed = state
                    .votes
                    .listed
                    .iter_mut()
                    .rev()
                    .find(|listed| listed.endpoint == endpoint && listed.removed.is_none())
                    .ok_or(status::MALFORMED)?;
                listed.removed = Some((epoch, block_time(input)));
                window(listed)
            }
            _ => return Err(status::MALFORMED),
        };
        eligibility_event(out, input, state.votes.changes(), &changed);
    }
    Ok((decision.id, locked))
}

/// B §5 idle Boosts: the parts of `[earned_from, earned_to)` inside the
/// endpoint's windows, as witnessed by the root's own messages (see
/// [`Votes::witness`]), answered oldest first to the canonical Boosts that
/// asked; nothing when no part is eligible.
pub fn idle(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let x: Idle = args(input.message.body())?;
    if !canonical_boosts(s, sender, &x.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    // Each answer is paid by one attached route: the root never pays.
    let mut routes = amount_of(input.message.extra(), SHELL_CURRENCY_ID)
        / tee_market_api::ROOT_IDLE_REPLY_FUNDING;
    if routes == 0 {
        return Err(status::NOT_COVERED);
    }
    let Some(accepted) = s.votes.boosts_code(&x.code).copied() else {
        crate::outdated(
            out,
            input,
            sender,
            x.earned_to.saturating_sub(x.earned_from).into(),
            &x.code,
            0,
        );
        return Ok(());
    };
    for l in s.votes.windows(&x.endpoint) {
        let from = x
            .earned_from
            .max(u64::from(l.admitted_at))
            .max(u64::from(accepted.from_time));
        let to = l
            .removed
            .map_or(x.earned_to, |(_, at)| x.earned_to.min(u64::from(at)));
        if to > from && routes > 0 {
            routes -= 1;
            out.send_with_fuel(
                sender,
                method::BOOSTS_IDLE_CREDIT,
                Vec::new(),
                IdleCredit {
                    earned_from: from,
                    earned_to: to,
                }
                .to_body(),
                tee_market_api::BOOSTS_CREDIT_FUEL,
            );
        }
    }
    Ok(())
}

fn window(l: &Listed) -> EligibilityWindow {
    EligibilityWindow {
        endpoint: l.endpoint,
        admitted_epoch: l.admitted_epoch,
        removed_epoch: l.removed.map_or(u64::MAX, |(e, _)| e),
    }
}

/// B §5: one internal event per eligibility change, numbered by `seq`, the
/// count of changes so far. Books read the last of them from the ring and
/// ask for the list only when they missed one.
fn eligibility_event(out: &mut Out, input: &MessageInput<'_>, seq: u64, w: &EligibilityWindow) {
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: ELIGIBILITY_EVENT_CLASS,
        event_name: event::ROOT_ELIGIBILITY.into(),
        topics: vec![addr(input.destination).0.to_vec()],
        fields_binary: common::event_fields(&[
            ("admitted_epoch", EventValue::U64(w.admitted_epoch)),
            ("endpoint", EventValue::Data(w.endpoint.to_vec())),
            ("removed_epoch", EventValue::U64(w.removed_epoch)),
            ("seq", EventValue::U64(seq)),
        ]),
    });
}

/// B §5: the canonical Book of `model_hash`/`flags` gets the whole
/// eligibility list, as of the current change count, in pages of
/// `ELIGIBILITY_PAGE` windows. The request pays every page's route: the root
/// never pays, and refuses a request that does not cover them all.
pub fn eligibility_list(s: &State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let x: EligibilityList = args(input.message.body())?;
    if common::crypto::sha256(x.model_name.as_bytes()) != x.model_hash
        || sender != k1::book(&s.shared, &x.model_name, x.flags)
    {
        return Err(status::UNAUTHORIZED);
    }
    let all = &s.votes.listed;
    let page = ELIGIBILITY_PAGE as usize;
    let pages = tee_market_api::eligibility_page_count(all.len()).ok_or(status::NOT_COVERED)?;
    let prepaid = tee_market_api::eligibility_prepaid_pages(amount_of(
        input.message.extra(),
        SHELL_CURRENCY_ID,
    ))
    .ok_or(status::NOT_COVERED)?;
    if prepaid < pages {
        return Err(status::NOT_COVERED);
    }
    let seq = s.votes.changes();
    for n in 0..pages {
        let (start, end) = (n * page, all.len().min((n + 1) * page));
        out.send_with_fuel(
            sender,
            method::BOOK_ELIGIBILITY_PAGE,
            Vec::new(),
            EligibilityPage {
                seq,
                start: start as u32,
                more: end < all.len(),
                windows: all[start..end].iter().map(window).collect(),
            }
            .to_body(),
            tee_market_api::BOOK_ELIGIBILITY_PAGE_FUEL,
        );
    }
    Ok(())
}

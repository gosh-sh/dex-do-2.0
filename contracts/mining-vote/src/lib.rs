#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{vec, vec::Vec};
use avm_contract_sdk::*;
use common::{addr, amount_of, args, internal_caller, respond, Out, Result};
use tee_market_api::{
    event, k1, method, proposal_acceptance, proposal_early_acceptance, status, Address, Decode,
    DecodeError, Encode, MiningVoteDecision, MiningVoteInit, Reader, Reclaim, Shared, Vote,
    VoteResult, ACTION_ADMIT, ACTION_REMOVE, CHOICE_NO, CHOICE_YES, MINING_FUEL, MINING_ROUTE,
    MINING_VOTE_OPENED_EVENT_CLASS, MIN_BALLOT, NACKL_CURRENCY_ID, ROLE_MINING_VOTE,
    ROLE_PUBLICATION, ROOT_FEE, ROOT_REPLY, SHELL_CURRENCY_ID, VOTE_FINALIZE_FUNDING,
};

#[cfg(feature = "provider-eligibility-prototype")]
const RESULT_FUEL: u128 = tee_market_api::provider_funding::DECISION_RECEIVER_FUEL;
#[cfg(not(feature = "provider-eligibility-prototype"))]
const RESULT_FUEL: u128 = MINING_FUEL;
const RESULT_ROUTE: u128 = RESULT_FUEL + tee_market_api::DELIVERY_FEE;
#[cfg(feature = "provider-eligibility-prototype")]
const POPULATION_FUEL: u128 = tee_market_api::provider_funding::POPULATION_RECEIVER_FUEL;
#[cfg(not(feature = "provider-eligibility-prototype"))]
const POPULATION_FUEL: u128 = MINING_FUEL;
const FINALIZE_FUNDING: u128 =
    VOTE_FINALIZE_FUNDING + (RESULT_FUEL - MINING_FUEL) + (POPULATION_FUEL - MINING_FUEL);
const EARLY_FINALIZE_FUNDING: u128 = ROOT_FEE + RESULT_ROUTE + tee_market_api::CALLBACK_FEE;

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    terms: MiningVoteInit,
    id: u64,
    yes: u128,
    no: u128,
    held: u128,
    decided: bool,
    awaiting_population: bool,
    /// A native callback handler is unique within this proposal, not reused
    /// after definitive refusal. The VM binds it to the original message hash.
    callback_attempt: u64,
    population: Option<u128>,
    result_dispatched: bool,
    awaiting_result: bool,
    result_applied: bool,
}

impl Encode for State {
    fn encode(&self, out: &mut Vec<u8>) {
        self.terms.encode(out);
        self.id.encode(out);
        self.yes.encode(out);
        self.no.encode(out);
        self.held.encode(out);
        self.decided.encode(out);
        self.awaiting_population.encode(out);
        self.callback_attempt.encode(out);
        self.population.encode(out);
        self.result_dispatched.encode(out);
        self.awaiting_result.encode(out);
        self.result_applied.encode(out);
    }
}

impl Decode for State {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            terms: r.get()?,
            id: r.get()?,
            yes: r.get()?,
            no: r.get()?,
            held: r.get()?,
            decided: r.get()?,
            awaiting_population: r.get()?,
            callback_attempt: r.get()?,
            population: r.get()?,
            result_dispatched: r.get()?,
            awaiting_result: r.get()?,
            result_applied: r.get()?,
        })
    }
}

pub struct MiningVote;

impl Contract for MiningVote {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input
        .message
        .extra()
        .iter()
        .any(|c| ![SHELL_CURRENCY_ID, NACKL_CURRENCY_ID].contains(&c.currency_id))
    {
        return Err(status::MALFORMED);
    }
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    let Caller::Internal(sender) = input.caller else {
        common::shell_only(input.message.extra())?;
        return Ok(Out::new().finish_raw(vec![ROLE_PUBLICATION]));
    };
    let id = u64::from_le_bytes(deploy.salt().try_into().map_err(|_| status::MALFORMED)?);
    let terms = MiningVoteInit::from_bytes(deploy.init_data()).map_err(|_| status::MALFORMED)?;
    if id == 0
        || !matches!(terms.action, ACTION_ADMIT | ACTION_REMOVE)
        || !tee_market_api::canonical_endpoint(&terms.endpoint)
    {
        return Err(status::MALFORMED);
    }
    let me = addr(input.destination);
    let shared = k1::shared_with_root(&me.dapp_id(), &terms.ids, &terms.root_account);
    let root = k1::mining_root(&shared);
    if addr(sender) != root
        || deploy.owner_id() != root.account_id()
        || !deploy.ui_name().is_empty()
        || me != k1::mining_vote(&root, &deploy.package_id(), id, &terms)
    {
        return Err(status::UNAUTHORIZED);
    }

    let mut out = Out::new();
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: MINING_VOTE_OPENED_EVENT_CLASS,
        event_name: event::MINING_VOTE_OPENED.into(),
        topics: vec![me.0.to_vec()],
        fields_binary: common::event_fields(&[
            ("closes_at", EventValue::U64(terms.closes_at.into())),
            ("id", EventValue::U64(id)),
            (
                "init_hash",
                EventValue::Data(tee_market_api::blake3::hash(deploy.init_data()).to_vec()),
            ),
        ]),
    });
    let initial = terms.initial_ballot;
    if amount_of(input.message.extra(), NACKL_CURRENCY_ID) != initial.map_or(0, |v| v.amount)
        || initial.is_some_and(|v| v.amount == 0 || !matches!(v.choice, CHOICE_YES | CHOICE_NO))
    {
        return Err(status::MALFORMED);
    }
    if let Some(v) = initial {
        let destination = k1::boosts(&shared, &k1::wallet(&shared, &v.wallet_key));
        out.send_with_fuel(
            destination,
            method::BOOSTS_INITIAL_VOTE,
            Vec::new(),
            tee_market_api::InitialVote {
                request_id: v.request_id,
                vote: tee_market_api::BoostsVote {
                    id,
                    proposal: me,
                    choice: v.choice,
                    amount: v.amount,
                    wallet_key: v.wallet_key,
                },
            }
            .to_body(),
            MINING_FUEL,
        );
    }
    if let Some(v) = initial {
        let voter = k1::boosts(&shared, &k1::wallet(&shared, &v.wallet_key));
        out.event(
            event::MINING_VOTE_VOTE,
            &[me],
            &[
                ("amount", EventValue::U128(v.amount)),
                ("choice", EventValue::U64(v.choice.into())),
                ("id", EventValue::U64(id)),
                ("voter", EventValue::Address(common::avm(voter))),
            ],
        );
    }
    let state = State {
        terms,
        id,
        yes: initial
            .filter(|v| v.choice == CHOICE_YES)
            .map_or(0, |v| v.amount),
        no: initial
            .filter(|v| v.choice == CHOICE_NO)
            .map_or(0, |v| v.amount),
        held: initial.map_or(0, |v| v.amount),
        decided: false,
        awaiting_population: false,
        callback_attempt: 0,
        population: None,
        result_dispatched: false,
        awaiting_result: false,
        result_applied: false,
    };
    let mut output = finish(out, &state);
    if initial.is_some() {
        output.outbound_event_reads.push(EventReadEntry {
            outbound_index: 0,
            reads: {
                let mut reads = vec![
                    InternalEventReadRequest {
                        source: common::avm(root),
                        event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
                    },
                    InternalEventReadRequest {
                        source: common::avm(me),
                        event_class: MINING_VOTE_OPENED_EVENT_CLASS,
                    },
                ];
                reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
                reads
            },
        });
    }
    Ok(output)
}

fn finish(out: Out, state: &State) -> MessageOutput {
    let mut raw = vec![ROLE_MINING_VOTE];
    state.encode(&mut raw);
    out.finish_raw(raw)
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    let Some((&ROLE_MINING_VOTE, raw)) = input.state.split_first() else {
        return Err(status::MALFORMED);
    };
    let mut state = State::from_bytes(raw).map_err(|_| status::MALFORMED)?;
    if input.message.is_callback() {
        let me = addr(input.destination);
        let shared =
            k1::shared_with_root(&me.dapp_id(), &state.terms.ids, &state.terms.root_account);
        let mut out = Out::new();
        let root = k1::mining_root(&shared);
        root_callback(input, &mut out, &mut state, root)?;
        return Ok(finish_with_admission(out, &state, root));
    }
    let method = input.message.method_id();
    if method == method::RECEIVE {
        common::shell_only(input.message.extra())?;
        common::empty_json(input.message.body())?;
        return Ok(finish(Out::new(), &state));
    }

    let mut out = Out::new();
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let me = addr(input.destination);
    let shared = k1::shared_with_root(&me.dapp_id(), &state.terms.ids, &state.terms.root_account);
    match method {
        method::MINING_VOTE_VOTE => {
            let ballot: Vote = args(input.message.body())?;
            check_boosts(&shared, sender, &ballot.wallet_key)?;
            vote(input, &mut out, &mut state, sender, ballot)?;
        }
        method::MINING_VOTE_RECLAIM => {
            let reclaim: Reclaim = args(input.message.body())?;
            check_boosts(&shared, sender, &reclaim.wallet_key)?;
            return_ballot(
                input,
                &mut out,
                &mut state,
                sender,
                reclaim,
                k1::mining_root(&shared),
            )?;
        }
        method::MINING_VOTE_FINALIZE => {
            finalize(input, &mut out, &mut state, k1::mining_root(&shared))?;
        }
        _ => return Err(status::MALFORMED),
    }
    Ok(finish_with_admission(out, &state, k1::mining_root(&shared)))
}

fn finish_with_admission(out: Out, state: &State, _root: Address) -> MessageOutput {
    let output = finish(out, state);
    #[cfg(feature = "provider-eligibility-prototype")]
    let output = {
        let mut output = output;
        use tee_market_api::provider_admission::{EVENT_CLASS, PROVIDER_ELIGIBILITY_PACKAGE};

        for (index, send) in output.outbound_intents.iter().enumerate() {
            if matches!(
                send.method_id,
                method::ROOT_VOTE_DECIDED | method::ROOT_VOTE_EARLY_DECIDED
            ) {
                let provider = common::crypto::sha256(&state.terms.endpoint);
                let source =
                    k1::provider_eligibility(&_root, &PROVIDER_ELIGIBILITY_PACKAGE, &provider);
                output.outbound_event_reads.push(EventReadEntry {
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
    output
}

fn check_boosts(shared: &Shared, sender: Address, key: &[u8; 32]) -> Result<()> {
    let wallet = k1::wallet(shared, key);
    if sender != k1::boosts(shared, &wallet) {
        return Err(status::UNAUTHORIZED);
    }
    Ok(())
}

fn funded_reply(input: &MessageInput<'_>) -> Result<()> {
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < tee_market_api::ROOT_REPLY_FUNDING {
        return Err(status::NOT_COVERED);
    }
    Ok(())
}

fn vote(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut State,
    sender: Address,
    ballot: Vote,
) -> Result<()> {
    if input.context.block_time >= state.terms.closes_at || state.decided {
        return Err(status::CLOSED);
    }
    // An early decision in flight carries the exact immutable tally. Only
    // its authenticated native outcome may close or reopen that tally.
    if state.awaiting_result {
        return Err(status::NOT_READY);
    }
    let extra = input.message.extra();
    if extra
        .iter()
        .any(|c| !matches!(c.currency_id, NACKL_CURRENCY_ID | SHELL_CURRENCY_ID))
    {
        return Err(status::MALFORMED);
    }
    funded_reply(input)?;
    let amount = amount_of(extra, NACKL_CURRENCY_ID);
    let accepted = ballot.id == state.id
        && input.context.block_time < state.terms.closes_at
        && amount >= MIN_BALLOT
        && ballot.locked == amount
        && matches!(ballot.choice, CHOICE_YES | CHOICE_NO);

    if !accepted {
        return Err(status::MALFORMED);
    }
    if accepted {
        let side = if ballot.choice == CHOICE_YES {
            &mut state.yes
        } else {
            &mut state.no
        };
        *side = side.checked_add(amount).ok_or(status::FULL)?;
        state.held = state.held.checked_add(amount).ok_or(status::FULL)?;
        out.event(
            event::MINING_VOTE_VOTE,
            &[addr(input.destination)],
            &[
                ("amount", EventValue::U128(amount)),
                ("choice", EventValue::U64(ballot.choice.into())),
                ("id", EventValue::U64(state.id)),
                ("voter", EventValue::Address(common::avm(sender))),
            ],
        );
    }

    reply(
        out,
        sender,
        method::BOOSTS_VOTE_RESULT,
        VoteResult {
            id: ballot.id,
            choice: ballot.choice,
            locked: ballot.locked,
            amount,
            accepted,
        },
        if accepted { 0 } else { amount },
    );
    Ok(())
}

fn return_ballot(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut State,
    sender: Address,
    reclaim: Reclaim,
    root: Address,
) -> Result<()> {
    common::shell_only(input.message.extra())?;
    funded_reply(input)?;
    let accepted = state.result_dispatched
        && reclaim.id == state.id
        && input.context.block_time >= state.terms.closes_at
        && reclaim.amount > 0
        && reclaim.amount <= state.held
        && reclaim.amount <= amount_of(input.extra, NACKL_CURRENCY_ID)
        && reclaim.locked <= reclaim.amount
        && matches!(reclaim.choice, CHOICE_YES | CHOICE_NO);
    if accepted {
        state.held -= reclaim.amount;
        out.event(
            event::MINING_VOTE_RETURNED,
            &[addr(input.destination)],
            &[
                ("amount", EventValue::U128(reclaim.amount)),
                ("id", EventValue::U64(state.id)),
                ("voter", EventValue::Address(common::avm(sender))),
            ],
        );
    }
    reply(
        out,
        sender,
        method::BOOSTS_RECLAIM_RESULT,
        VoteResult {
            id: reclaim.id,
            choice: reclaim.choice,
            locked: reclaim.locked,
            amount: reclaim.amount,
            accepted,
        },
        if accepted { reclaim.amount } else { 0 },
    );
    if accepted && state.held == 0 && state.result_applied {
        sweep(
            input,
            out,
            root,
            reclaim.amount,
            tee_market_api::ROOT_REPLY_FUNDING,
        );
    }
    Ok(())
}

fn reply(out: &mut Out, to: Address, method: u64, result: VoteResult, nackl: u128) {
    let mut value = if nackl > 0 {
        vec![CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount: nackl,
        }]
    } else {
        Vec::new()
    };
    // Transfer the already funded reply tariff to the Boosts settling custody.
    // The original caller attachment and receiver reserve are unchanged.
    value.push(CurrencyAmount {
        currency_id: SHELL_CURRENCY_ID,
        amount: ROOT_REPLY,
    });
    out.send_with_fuel(to, method, value, result.to_body(), MINING_FUEL);
}

/// A complete authenticated Root snapshot at the start of this receiver's
/// block. It is a precheck only; the Root rechecks its actual committed
/// total_locked atomically when the early decision reaches it.
fn observed_total_locked(input: &MessageInput<'_>, root: Address) -> Result<u128> {
    let reads = input
        .internal_event_reads()
        .map_err(|_| status::MALFORMED)?;
    let (_, events) = reads
        .into_iter()
        .find(|(request, _)| {
            request.source == common::avm(root)
                && request.event_class == tee_market_api::ROOT_TOTAL_LOCKED_CLASS
        })
        .ok_or(status::NOT_READY)?;
    let mut latest = None;
    for observed in events {
        if observed.event_class != tee_market_api::ROOT_TOTAL_LOCKED_CLASS
            || observed.event_name != event::ROOT_TOTAL_LOCKED
            || observed.topics != [root.0.as_slice()]
            || observed.time > input.context.block_time
            || latest.is_some_and(|(time, _)| time > observed.time)
        {
            return Err(status::MALFORMED);
        }
        let fields = decode_event_fields(observed.fields_binary).map_err(|_| status::MALFORMED)?;
        let [EventField {
            name,
            value: EventValue::U128(locked),
        }] = fields.as_slice()
        else {
            return Err(status::MALFORMED);
        };
        if name != "total_locked" {
            return Err(status::MALFORMED);
        }
        latest = Some((observed.time, *locked));
    }
    latest.map(|(_, locked)| locked).ok_or(status::NOT_READY)
}

/// The ordinary explicit finalize caller funds only the existing result
/// route. No automatic ballot charge, population query, or custody change.
fn finalize_early(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut State,
    root: Address,
) -> Result<()> {
    if state.population.is_some() || state.result_dispatched || state.result_applied {
        return Err(status::MALFORMED);
    }
    let locked = observed_total_locked(input, root)?;
    if !proposal_early_acceptance(locked, state.yes, state.no).ok_or(status::FULL)? {
        return Err(status::NOT_READY);
    }
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < EARLY_FINALIZE_FUNDING
        || amount_of(input.extra, SHELL_CURRENCY_ID) < EARLY_FINALIZE_FUNDING
    {
        return Err(status::NOT_COVERED);
    }
    let supply = locked.max(state.yes.checked_add(state.no).ok_or(status::FULL)?);
    state.callback_attempt = state.callback_attempt.checked_add(1).ok_or(status::FULL)?;
    state.awaiting_result = true;
    // Undecided + awaiting_result is the native early attempt. The Root's
    // actual successful acknowledgment, not a local snapshot, closes it.
    out.send_with_handler(
        root,
        method::ROOT_VOTE_EARLY_DECIDED,
        common::shell(ROOT_FEE),
        MiningVoteDecision {
            terms: state.terms.clone(),
            id: state.id,
            accepted: true,
            yes: state.yes,
            no: state.no,
            supply,
        }
        .to_body(),
        RESULT_FUEL,
        state.callback_attempt,
    );
    Ok(())
}

fn finalize(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut State,
    root: Address,
) -> Result<()> {
    common::shell_only(input.message.extra())?;
    common::empty_body(input.message.body())?;
    if state.decided {
        // The tally and its population are immutable. Never query population
        // again, and never retry a result whose native outcome is unknown.
        if state.result_applied || state.awaiting_result {
            return Err(status::CLOSED);
        }
        // Only a known failed dispatch or a result not yet dispatched can
        // use this path. Actual operating funds fund this attempt.
        return dispatch_result(input, out, state, root);
    }
    if state.awaiting_result || state.awaiting_population {
        return Err(status::NOT_READY);
    }
    if input.context.block_time < state.terms.closes_at {
        return finalize_early(input, out, state, root);
    }
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < FINALIZE_FUNDING {
        return Err(status::NOT_COVERED);
    }
    state.callback_attempt = state.callback_attempt.checked_add(1).ok_or(status::FULL)?;
    state.awaiting_population = true;
    // Keep the result's existing fee and route funding here. The original
    // request's prepaid native callback carries Root's answer; there is no
    // independently fallible ordinary reply. The child's operating balance
    // pays the callback charge under G6.
    out.send_with_handler(
        root,
        method::ROOT_VOTE_POPULATION,
        common::shell(ROOT_FEE + ROOT_REPLY),
        MiningVoteDecision {
            terms: state.terms.clone(),
            id: state.id,
            accepted: false,
            yes: state.yes,
            no: state.no,
            supply: 0,
        }
        .to_body(),
        POPULATION_FUEL,
        state.callback_attempt,
    );
    Ok(())
}

fn root_callback(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut State,
    root: Address,
) -> Result<()> {
    common::shell_only(input.message.extra())?;
    let (CanonicalMessage::Internal(message), Caller::Internal(sender)) =
        (input.message, input.caller)
    else {
        return Err(status::UNAUTHORIZED);
    };
    let header = message.callback.ok_or(status::UNAUTHORIZED)?;
    if message.source != sender
        || addr(sender) != root
        || header.cause_address != input.destination
        || message.method_id != state.callback_attempt
        || state.callback_attempt == 0
    {
        return Err(status::UNAUTHORIZED);
    }
    if state.awaiting_result {
        if !state.decided {
            if state.awaiting_population
                || state.population.is_some()
                || state.result_dispatched
                || state.result_applied
            {
                return Err(status::MALFORMED);
            }
            if header.status_code != 0 {
                if !message.body.is_empty() {
                    return Err(status::MALFORMED);
                }
                state.awaiting_result = false;
                return Ok(());
            }
            let current: tee_market_api::VotePopulation = args(message.body)?;
            if current.id != state.id
                || !proposal_early_acceptance(current.locked, state.yes, state.no)
                    .ok_or(status::FULL)?
            {
                return Err(status::UNAUTHORIZED);
            }
            state.population = Some(current.locked);
            state.decided = true;
            state.awaiting_result = false;
            state.result_dispatched = true;
            state.result_applied = true;
            if state.held == 0 {
                sweep(input, out, root, 0, 0);
            }
            return Ok(());
        }
        if !message.body.is_empty() {
            return Err(status::MALFORMED);
        }
        state.awaiting_result = false;
        if header.status_code == 0 {
            state.result_applied = true;
            if state.held == 0 {
                sweep(input, out, root, 0, 0);
            }
        }
        return Ok(());
    }
    if state.decided {
        return Err(status::CLOSED);
    }
    if !state.awaiting_population || input.context.block_time < state.terms.closes_at {
        return Err(status::NOT_READY);
    }
    if header.status_code != 0 {
        if !message.body.is_empty() {
            return Err(status::MALFORMED);
        }
        state.awaiting_population = false;
        return Ok(());
    }
    let current: tee_market_api::VotePopulation = args(message.body)?;
    if current.id != state.id {
        return Err(status::UNAUTHORIZED);
    }
    proposal_acceptance(current.locked, state.yes, state.no).ok_or(status::FULL)?;
    state.population = Some(current.locked);
    state.awaiting_population = false;
    state.decided = true;
    // Preserve the valid population even if the result cannot be funded yet.
    if amount_of(input.extra, SHELL_CURRENCY_ID)
        >= ROOT_FEE + RESULT_ROUTE + tee_market_api::CALLBACK_FEE
        && state.callback_attempt < u64::MAX
    {
        dispatch_result(input, out, state, root)?;
    }
    Ok(())
}

fn dispatch_result(
    input: &MessageInput<'_>,
    out: &mut Out,
    state: &mut State,
    root: Address,
) -> Result<()> {
    if !state.decided || state.awaiting_result || state.result_applied {
        return Err(status::NOT_READY);
    }
    if amount_of(input.extra, SHELL_CURRENCY_ID)
        < ROOT_FEE + RESULT_ROUTE + tee_market_api::CALLBACK_FEE
    {
        return Err(status::NOT_COVERED);
    }
    let population = state.population.ok_or(status::MALFORMED)?;
    let (accepted, supply) =
        proposal_acceptance(population, state.yes, state.no).ok_or(status::FULL)?;
    state.callback_attempt = state.callback_attempt.checked_add(1).ok_or(status::FULL)?;
    state.awaiting_result = true;
    state.result_dispatched = true;
    out.send_with_handler(
        root,
        method::ROOT_VOTE_DECIDED,
        common::shell(ROOT_FEE),
        MiningVoteDecision {
            terms: state.terms.clone(),
            id: state.id,
            accepted,
            yes: state.yes,
            no: state.no,
            supply,
        }
        .to_body(),
        RESULT_FUEL,
        state.callback_attempt,
    );
    Ok(())
}

/// Move the native balance left after the result or the last custody return.
/// Every potentially paid route needs its native fee and FUEL reserve.
fn sweep(
    input: &MessageInput<'_>,
    out: &mut Out,
    root: Address,
    returned_nackl: u128,
    committed_shell: u128,
) {
    // The pinned AVM limits one message to eight currency entries.
    const CURRENCIES_PER_MESSAGE: usize = 8;
    let mut value: Vec<_> = input
        .extra
        .iter()
        .filter_map(|mut currency| {
            if currency.currency_id == SHELL_CURRENCY_ID {
                return None;
            }
            if currency.currency_id == NACKL_CURRENCY_ID {
                currency.amount -= returned_nackl;
            }
            (currency.amount != 0).then_some(currency)
        })
        .collect();
    let shell = amount_of(input.extra, SHELL_CURRENCY_ID).saturating_sub(committed_shell);
    let route_count = (value.len() + 1).div_ceil(CURRENCIES_PER_MESSAGE) as u128;
    let transferable = shell.saturating_sub(route_count * MINING_ROUTE);
    if transferable > 0 {
        let index = value.partition_point(|currency| currency.currency_id < SHELL_CURRENCY_ID);
        value.insert(
            index,
            CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount: transferable,
            },
        );
    }
    if shell < value.len().div_ceil(CURRENCIES_PER_MESSAGE) as u128 * MINING_ROUTE {
        return;
    }
    for currencies in value.chunks(CURRENCIES_PER_MESSAGE) {
        out.send_with_fuel(
            root,
            method::ROOT_VOTE_FUNDS,
            currencies.to_vec(),
            common::abi_bytes(&[]),
            MINING_FUEL,
        );
    }
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(MiningVote, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;

//! Fresh provider-event Root governance. Pending native delivery only.
//! Existing untagged Root remains explicit legacy compatibility; no live
//! migration or automatic activation.
use super::*;
use avm_contract_sdk::{
    CallbackIntent, EventValue, MessageOutput, OutboundIntent, StateOutputMode, StateUpdate,
};
use tee_market_api::{
    k1, method, status, MiningVoteDecision, Propose, StreamCode, ACTION_ADMIT, CALLBACK_FEE,
    DELIVERY_FEE, FEE_UNIT,
};

const WASM: [u8; 32] =
    k1::hex32("723acbb34a6900f953e436e3b038f604e5668894df1596bdee5ed5fb30083ab8");
const DESCRIPTOR: [u8; 32] =
    k1::hex32("acac1a0a223512e1568062c1aed33f688ab4efea2b52e4ca53abd21e44a16b9c");
const SELECTED: [u8; 32] =
    k1::hex32("8134e9ce03c04bedcfdf684ad55157a8bf884b061d48fc87a163ab297a06903c");
fn code() -> StreamCode {
    let c = k1::child_code(&WASM, &DESCRIPTOR);
    assert_eq!(
        c.package_id,
        tee_market_api::provider_admission::PROVIDER_ELIGIBILITY_PACKAGE
    );
    assert_eq!(c.selected_code_id, SELECTED);
    c
}
/// Authenticated latest provider status on the existing governance delivery.
pub(crate) fn read_admission(
    input: &MessageInput<'_>,
    provider: &[u8; 32],
) -> common::Result<Option<tee_market_api::provider_admission::AdmissionHistory>> {
    use avm_contract_sdk::{decode_event_fields, EventField, EventValue};
    use tee_market_api::provider_admission::{
        Admission, AdmissionHistory, ObservedAdmission, EVENT_CLASS, EVENT_NAME, FIELD_NAME,
    };
    let authority = provider_address(common::addr(input.destination), provider);
    let reads = input
        .internal_event_reads()
        .map_err(|_| status::MALFORMED)?;
    let (_, events) = reads
        .into_iter()
        .find(|(r, _)| r.source == common::avm(authority) && r.event_class == EVENT_CLASS)
        .ok_or(status::NOT_READY)?;
    if events.is_empty() {
        return Ok(None);
    }
    let mut observed = Vec::new();
    for e in events {
        if e.event_class != EVENT_CLASS
            || e.event_name != EVENT_NAME
            || e.topics != [authority.0.as_slice()]
        {
            return Err(status::MALFORMED);
        }
        let fields = decode_event_fields(e.fields_binary).map_err(|_| status::MALFORMED)?;
        let [EventField {
            name,
            value: EventValue::Data(bytes),
        }] = fields.as_slice()
        else {
            return Err(status::MALFORMED);
        };
        if name != FIELD_NAME {
            return Err(status::MALFORMED);
        }
        observed.push(ObservedAdmission {
            admission: Admission::from_bytes(bytes).map_err(|_| status::MALFORMED)?,
            time: e.time,
        });
    }
    AdmissionHistory::new(*provider, &observed, u64::from(input.context.block_time))
        .map(Some)
        .map_err(|_| status::MALFORMED)
}
fn quote() -> Quote {
    // Measured ordinary first-admission route: 12 attached + 1 receiver reserve.
    // The size×time inputs express the fixed 2 SHELL native rent hold; they do
    // not prescribe a charged-size estimate or a retention horizon.
    tee_market_api::provider_funding::first_admission_funding(
        2_000, 1_000_000, 1, FEE_UNIT, true, true,
    )
    .expect("fixed local quote")
}
/// Conservative ordinary governance update: no second Init. Two SHELL
/// replenish the provider from the existing Root governance-fee tranche;
/// past rent debt may require exceptional authorized retry.
fn update_quote() -> Quote {
    let receiver_fuel = 2 * FEE_UNIT;
    let route = receiver_fuel + DELIVERY_FEE + CALLBACK_FEE;
    let rent = 2 * FEE_UNIT;
    Quote {
        init_fee: 0,
        rent_reserve: rent,
        receiver_fuel,
        delivery_fee: DELIVERY_FEE,
        callback_fee: CALLBACK_FEE,
        attachment: rent,
        route,
        gross: rent + route,
    }
}
fn map(e: Error) -> u32 {
    match e {
        Error::Invalid => status::MALFORMED,
        Error::Full => status::FULL,
        Error::Funding => status::NOT_COVERED,
        Error::Missing | Error::WrongStage => status::NOT_READY,
        Error::Unauthorized => status::UNAUTHORIZED,
    }
}
fn balance(input: &MessageInput<'_>) -> u128 {
    common::amount_of(input.extra, SHELL_CURRENCY_ID)
}
fn shell_value(msg: &OutboundIntent) -> u128 {
    msg.extra
        .iter()
        .find(|x| x.currency_id == SHELL_CURRENCY_ID)
        .map_or(0, |x| x.amount)
}
/// Gross, conservative even for same-DApp delivery. Preserve the legacy
/// obligations and reserve the additional callback independently.
fn obligations(out: &MessageOutput) -> common::Result<u128> {
    let mut total = (out.callback_intents.len() as u128)
        .checked_mul(CALLBACK_FEE)
        .ok_or(status::FULL)?;
    for msg in &out.outbound_intents {
        total = total
            .checked_add(shell_value(msg))
            .and_then(|v| v.checked_add(msg.fuel_fee_shells))
            .and_then(|v| v.checked_add(DELIVERY_FEE))
            .ok_or(status::FULL)?;
    }
    Ok(total)
}
fn reserve_left(input: &MessageInput<'_>, out: &MessageOutput) -> common::Result<u128> {
    balance(input)
        .checked_sub(obligations(out)?)
        .ok_or(status::NOT_COVERED)
}
fn attach_callback(out: &mut MessageOutput, index: usize, handler: u64) -> common::Result<()> {
    if handler == 0
        || out
            .callback_intents
            .iter()
            .any(|c| c.outbound_index as usize == index)
        || index >= out.outbound_intents.len()
    {
        return Err(status::MALFORMED);
    }
    out.callback_intents.push(CallbackIntent {
        outbound_index: index as u32,
        handler_method_id: handler,
    });
    out.callback_intents.sort_by_key(|c| c.outbound_index);
    Ok(())
}
/// Exact first-admission metadata wire used by the local Provider constructor.
/// No `complete_through`: the root has not established a historical frontier.
fn observation_body(_obs: Observation, action: u8, revision: u64) -> Vec<u8> {
    let mut b = Vec::new();
    revision.encode(&mut b);
    action.encode(&mut b);
    k1::abi_bytes(&b)
}
fn deploy_body(root: Address, provider_hash: [u8; 32], obs: Observation) -> Vec<u8> {
    let c = code();
    let mut b = k1::deploy_envelope(
        &c,
        &root.account_id(),
        &k1::provider_eligibility_salt(&provider_hash),
        &k1::provider_eligibility_init(&root, &provider_hash),
    );
    let metadata = common::event_fields(&[(
        "observation",
        EventValue::Data(observation_body(obs, ACTION_ADMIT, 1)),
    )]);
    b[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
    b.extend_from_slice(&metadata);
    b
}
/// Ordered Root authorization carries the original governance observation;
/// the new provider binary status changes at actual native event publication.
fn update_body(obs: Observation, action: u8, revision: u64) -> common::Result<(u64, Vec<u8>)> {
    if !matches!(
        action,
        tee_market_api::ACTION_ADMIT | tee_market_api::ACTION_REMOVE
    ) || revision <= 1
        || !obs.valid()
    {
        return Err(status::MALFORMED);
    }
    Ok((0xba3f38f985ad4b24, observation_body(obs, action, revision)))
}
fn provider_address(root: Address, hash: &[u8; 32]) -> Address {
    k1::provider_eligibility(&root, &code().package_id, hash)
}

// Combine the legacy update and journal patches using original offsets, so
// journal bytes never shift into a rewritten multi-MiB suffix. Local feature
// still invokes exactly the old witness path (including old size limitations).
fn apply_ranges(raw: &[u8], patches: &[StatePatch], new_len: usize) -> common::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(new_len);
    let mut at = 0;
    for p in patches {
        let off = p.offset as usize;
        let end = off.checked_add(p.old_len as usize).ok_or(status::FULL)?;
        if off < at || end > raw.len() {
            return Err(status::MALFORMED);
        }
        out.extend_from_slice(&raw[at..off]);
        out.extend_from_slice(&p.new_bytes);
        at = end;
    }
    out.extend_from_slice(&raw[at..]);
    Ok(out)
}
fn combine(
    input: &MessageInput<'_>,
    prefix: &[u8],
    out: &mut MessageOutput,
    mut journal: Vec<StatePatch>,
) -> common::Result<()> {
    let update = out.state_update.take().ok_or(status::MALFORMED)?;
    let mut legacy = match update {
        StateUpdate::FullReplace(mut new) => {
            if new.is_empty() {
                return Err(status::MALFORMED);
            }
            new[0] = prefix[0];
            common::patches(prefix, &new).ok_or(status::FULL)?
        }
        StateUpdate::DataPatchList(p) => p,
    };
    if legacy
        .iter()
        .any(|p| p.offset as usize + p.old_len as usize > prefix.len())
        || journal.iter().any(|p| (p.offset as usize) < prefix.len())
    {
        return Err(status::MALFORMED);
    }
    legacy.append(&mut journal);
    let mut canonical: Vec<StatePatch> = Vec::new();
    for p in legacy {
        if let Some(last) = canonical.last_mut() {
            let end = last.offset.checked_add(last.old_len).ok_or(status::FULL)?;
            if p.offset < end {
                return Err(status::MALFORMED);
            }
            if p.offset == end {
                last.old_len = last.old_len.checked_add(p.old_len).ok_or(status::FULL)?;
                last.new_bytes.extend_from_slice(&p.new_bytes);
                continue;
            }
        }
        canonical.push(p);
    }
    let new_len = canonical
        .iter()
        .try_fold(input.state.len(), |len, p| {
            len.checked_sub(p.old_len as usize)?
                .checked_add(p.new_bytes.len())
        })
        .ok_or(status::FULL)?;
    if new_len > common::MAX_STATE_BYTES {
        return Err(status::FULL);
    }
    if input.required_state_output_mode == StateOutputMode::DataPatchList {
        if canonical.len() > common::MAX_PATCH_RANGES
            || canonical.iter().map(|p| p.new_bytes.len()).sum::<usize>() > common::MAX_PATCH_BYTES
        {
            return Err(status::FULL);
        }
        out.state_update = Some(StateUpdate::DataPatchList(canonical));
    } else {
        out.state_update = Some(StateUpdate::FullReplace(apply_ranges(
            input.state,
            &canonical,
            new_len,
        )?));
    }
    Ok(())
}

/// Exceptional governance delivery retry, never on a report. Owner chooses
/// a native rent attachment from the existing Root balance after an actual
/// failed/held attempt. No additional proposer payment or per-work traffic.
const RETRY: u64 = 0xc223e94937bae30b;
fn retry(
    input: &MessageInput<'_>,
    j: &Journal<'_>,
    prefix: &[u8],
) -> common::Result<MessageOutput> {
    let state = crate::State::from_bytes(prefix).map_err(|_| status::MALFORMED)?;
    if common::internal_caller(input, status::UNAUTHORIZED)? != k1::multisig(&state.shared)
        || input.message.is_callback()
        || input.message.has_callback_request()
    {
        return Err(status::UNAUTHORIZED);
    }
    common::shell_only(input.message.extra())?;
    if common::amount_of(input.message.extra(), SHELL_CURRENCY_ID) != 0 {
        return Err(status::MALFORMED);
    }
    let (id, (hash, rent)): (u64, ([u8; 32], u128)) = common::args(input.message.body())?;
    let (index, t) = j.locate(id).map_err(map)?;
    let root = common::addr(input.destination);
    if !matches!(t.stage, Stage::Held | Stage::Deficit)
        || t.provider != provider_address(root, &hash)
    {
        return Err(status::NOT_READY);
    }
    let first = t.observation.revision == 1;
    let action = if t.observation.revision.is_multiple_of(2) {
        tee_market_api::ACTION_REMOVE
    } else {
        ACTION_ADMIT
    };
    let mut quote = if first { quote() } else { update_quote() };
    if rent < quote.rent_reserve {
        return Err(status::NOT_COVERED);
    }
    quote.rent_reserve = rent;
    quote.attachment = quote.init_fee.checked_add(rent).ok_or(status::FULL)?;
    quote.gross = quote
        .attachment
        .checked_add(quote.route)
        .ok_or(status::FULL)?;
    if !Ticket::quote_valid(quote)
        || balance(input)
            .checked_sub(j.footer.held - t.held)
            .is_none_or(|v| v < quote.gross)
    {
        return Err(status::NOT_COVERED);
    }
    let next = Ticket {
        attempt: t.attempt.checked_add(1).ok_or(status::FULL)?,
        stage: Stage::Deploying,
        quote,
        held: 0,
        ..t
    };
    let (method_id, body) = if first {
        (0, deploy_body(root, hash, t.observation))
    } else {
        update_body(t.observation, action, t.observation.revision)?
    };
    let mut out = common::Out::new();
    out.send_with_handler(
        t.provider,
        method_id,
        common::shell(quote.attachment),
        body,
        quote.receiver_fuel,
        next.handler(),
    );
    let mut output = out.finish_raw(prefix.to_vec());
    let patches = j.patch(index, Some(t), Some(next)).map_err(map)?;
    combine(input, prefix, &mut output, patches)?;
    Ok(output)
}

pub(super) fn process(
    input: &MessageInput<'_>,
    minted: &mut u128,
) -> common::Result<MessageOutput> {
    // Only an initialized provider Root (including explicitly activated
    // retained Root) reaches this dispatcher. A role marker alone is not
    // a valid journal; malformed/truncated state fails closed.
    let j = Journal::open_borrowed(input.state).map_err(map)?;
    let prefix = &input.state[..j.start];
    if !prefix.first().copied().is_some_and(crate::provider_role) {
        return Err(status::MALFORMED);
    }
    #[cfg(feature = "shellnet-hybrid")]
    let checked_anchor = if crate::anchored_role(prefix[0]) {
        Some(crate::shellnet_hybrid::validate_prefix(
            prefix,
            common::addr(input.destination),
        )?)
    } else {
        None
    };
    let legacy = MessageInput {
        state: prefix,
        ..*input
    };
    let id = input.message.method_id();
    // Unlike the historical after-deadline compatibility path, a fresh
    // early result always belongs to an actual open native journal ticket.
    if id == method::ROOT_VOTE_EARLY_DECIDED && !input.message.is_callback() {
        let d: MiningVoteDecision = common::args(input.message.body())?;
        if !matches!(d.terms.action, ACTION_ADMIT | tee_market_api::ACTION_REMOVE) {
            return Err(status::MALFORMED);
        }
        let (_, ticket) = j.locate(d.id).map_err(map)?;
        if ticket.stage != Stage::Open {
            return Err(status::NOT_READY);
        }
    }
    if id == RETRY && !input.message.is_callback() {
        return retry(input, &j, prefix);
    }
    // The same GOSH owner controls the selected version in the existing
    // package. Preserve the validated provider journal byte-for-byte; never
    // interpret the old pre-journal role marker as valid provider state.
    if !input.message.is_callback() && id == method::CODE_UPGRADE {
        return crate::code_upgrade(input, crate::unchanged_state);
    }
    if id == method::RECEIVE && !input.message.is_callback() && !input.message.is_deploy() {
        common::shell_only(input.message.extra())?;
        common::empty_json(input.message.body())?;
        if prefix.len() > crate::MAX_ACCOUNT_DATA_BYTES {
            return Err(status::MALFORMED);
        }
        // No journal write or outbound effect is possible on RECEIVE.
        // Preserve the legacy witness if a historical window changes; when
        // none changes, return the whole account unchanged in its required
        // native output mode without rebuilding/diffing the legacy prefix.
        let Some((offset, votes)) = crate::witnessed_vote_section(&legacy) else {
            return Ok(common::Out::new().finish_update(crate::unchanged_state(input)));
        };
        let mut out =
            common::Out::new().finish_update(crate::witness_replace(&legacy, offset, &votes));
        combine(input, prefix, &mut out, Vec::new())?;
        return Ok(out);
    }
    if id == method::ROOT_VOTE_FUNDS
        && !input.message.is_callback()
        && !input.message.is_deploy()
        && input.state.len() <= common::MAX_STATE_BYTES
        && crate::hot_state::vote_funds_unchanged(
            &legacy,
            #[cfg(feature = "shellnet-hybrid")]
            checked_anchor.as_ref(),
        )
    {
        // Unlike commercial RECEIVE, this sweep accepts all native asset
        // currencies, but only an internal same-DApp caller and empty bytes.
        // Provider mode has no legacy time witness to advance; the uncommon
        // old layouts remain on the complete checked path below.
        let sender = common::internal_caller(input, status::UNAUTHORIZED)?;
        if sender.dapp_id() != input.destination.dapp_id {
            return Err(status::UNAUTHORIZED);
        }
        common::empty_body(input.message.body())?;
        // Preserve the complete legacy path's canonical zero-length marker
        // at the prefix end in patch mode; the full bytes are unchanged.
        let update = if input.required_state_output_mode == StateOutputMode::DataPatchList {
            StateUpdate::DataPatchList(vec![StatePatch {
                offset: u32::try_from(prefix.len()).map_err(|_| status::FULL)?,
                old_len: 0,
                new_bytes: Vec::new(),
            }])
        } else {
            crate::unchanged_state(input)
        };
        return Ok(common::Out::new().finish_update(update));
    }
    let mut patches = Vec::new();
    let mut held = j.footer.held;
    if input.message.is_callback() {
        let proposal_id = id >> 16;
        // Root previously emitted no native callbacks. Tagged local handler
        // namespace uses monotonic proposal id + nonzero attempt; stale
        // local receipts cannot settle any later attempt.
        if proposal_id != 0 && proposal_id <= j.footer.last_id && (id & 0xffff) != 0 {
            patches = j.callback(input, balance(input)).map_err(map)?;
            // Legacy callback spends nothing; do not treat failure-returned
            // value as new free collateral. The actual journal patch contains
            // the new bounded hold. Old NACKL custody stays untouched.
            // The authenticated callback changes only its journal ticket.
            // Supply an unchanged prefix to the internal combiner as empty
            // ranges, even when the host requires FullReplace. The combiner
            // still materializes that final full image once, with its normal
            // bounds checks; no copy or bytewise diff of an identical prefix.
            let mut out = common::Out::new().finish_update(StateUpdate::DataPatchList(Vec::new()));
            combine(input, prefix, &mut out, patches)?;
            return Ok(out);
        }
        let mut out = crate::process_legacy(&legacy, minted)?;
        combine(input, prefix, &mut out, patches)?;
        return Ok(out);
    }
    // Persisted records are only written through checked Ticket/patch
    // methods. The borrowed footer/index avoids a full queue decode for
    // every ordinary work, claim or governance message.
    let before = if id == method::ROOT_PROPOSE {
        Some(crate::State::from_bytes(prefix).map_err(|_| status::MALFORMED)?)
    } else {
        None
    };
    let mut out = match crate::hot_state::process(
        &legacy,
        minted,
        balance(input).saturating_sub(held),
        #[cfg(feature = "shellnet-hybrid")]
        checked_anchor.as_ref(),
    )? {
        Some(out) => out,
        None => crate::process_legacy(&legacy, minted)?,
    };
    if id == method::ROOT_PROPOSE {
        let call: Propose = common::args(input.message.body())?;
        if matches!(call.action, ACTION_ADMIT | tee_market_api::ACTION_REMOVE) {
            let s = before.as_ref().ok_or(status::MALFORMED)?;
            let proposal_id = s
                .votes
                .proposals()?
                .next_id
                .checked_add(1)
                .ok_or(status::FULL)?;
            let msg = out.outbound_intents.first().ok_or(status::MALFORMED)?;
            if !msg.body.starts_with(b"ACDP") || msg.method_id != s.vote_code.deploy_method {
                return Err(status::MALFORMED);
            }
            let proposal = common::addr(msg.destination);
            let hash = common::crypto::sha256(&call.endpoint);
            let provider = provider_address(common::addr(input.destination), &hash);
            let q = if read_admission(input, &hash)?.is_some() {
                update_quote()
            } else {
                quote()
            };
            if q.gross
                .checked_add(CALLBACK_FEE)
                .is_none_or(|v| v > ROOT_PROPOSAL_FEE_TRANCHE)
            {
                return Err(status::NOT_COVERED);
            }
            attach_callback(&mut out, 0, (proposal_id << 16) | 1)?;
            patches = j
                .reserve(
                    proposal_id,
                    proposal,
                    provider,
                    q,
                    reserve_left(input, &out)?,
                )
                .map_err(map)?;
            held = held.checked_add(q.gross).ok_or(status::FULL)?;
        }
    } else if matches!(
        id,
        method::ROOT_VOTE_DECIDED | method::ROOT_VOTE_EARLY_DECIDED
    ) {
        let decision: MiningVoteDecision = common::args(input.message.body())?;
        if matches!(
            decision.terms.action,
            ACTION_ADMIT | tee_market_api::ACTION_REMOVE
        ) {
            if let Ok((index, t)) = j.locate(decision.id) {
                if t.stage != Stage::Open {
                    return Err(status::NOT_READY);
                }
                let hash = common::crypto::sha256(&decision.terms.endpoint);
                let root = common::addr(input.destination);
                if t.proposal != common::internal_caller(input, status::UNAUTHORIZED)?
                    || t.provider != provider_address(root, &hash)
                {
                    return Err(status::UNAUTHORIZED);
                }
                let (active, revision) = if !decision.accepted {
                    (false, 0)
                } else {
                    let history = read_admission(input, &hash)?;
                    let active = history.as_ref().is_some_and(|h| h.latest_admitted());
                    let revision = history
                        .as_ref()
                        .map_or(0, |h| h.latest_revision())
                        .checked_add(1)
                        .ok_or(status::FULL)?;
                    (active, revision)
                };
                let changed =
                    decision.accepted && active != (decision.terms.action == ACTION_ADMIT);
                if changed {
                    let first = revision == 1;
                    if first && t.quote.init_fee != tee_market_api::INIT_FEE {
                        return Err(status::NOT_READY);
                    }
                    if first && decision.terms.action != ACTION_ADMIT {
                        return Err(status::MALFORMED);
                    }
                    let obs = Observation { revision };
                    j.accept_first(decision.id, obs).map_err(map)?;
                    let quote = if first { t.quote } else { update_quote() };
                    if quote.gross > t.held {
                        return Err(status::NOT_COVERED);
                    }
                    if reserve_left(input, &out)? < held {
                        // Do not publish a transition when its real native
                        // funding is absent. Accepted legacy state retains
                        // a bounded hold for explicit exceptional recovery.
                        let next = Ticket {
                            stage: Stage::Held,
                            held: quote.gross,
                            quote,
                            observation: obs,
                            ..t
                        };
                        patches = j.patch(index, Some(t), Some(next)).map_err(map)?;
                        held = held
                            .checked_sub(t.held - quote.gross)
                            .ok_or(status::MALFORMED)?;
                    } else {
                        let next = Ticket {
                            attempt: t.attempt.checked_add(1).ok_or(status::FULL)?,
                            stage: Stage::Deploying,
                            held: 0,
                            quote,
                            observation: obs,
                            ..t
                        };
                        let (method_id, body) = if first {
                            (0, deploy_body(root, hash, obs))
                        } else {
                            update_body(obs, decision.terms.action, revision)?
                        };
                        patches = j.patch(index, Some(t), Some(next)).map_err(map)?;
                        let index = out.outbound_intents.len();
                        out.outbound_intents.push(OutboundIntent {
                            input_index: 0,
                            destination: common::avm(t.provider),
                            fuel_fee_shells: quote.receiver_fuel,
                            extra: if quote.attachment == 0 {
                                Vec::new()
                            } else {
                                common::shell(quote.attachment)
                            },
                            method_id,
                            body,
                        });
                        attach_callback(&mut out, index, next.handler())?;
                        held = held.checked_sub(t.held).ok_or(status::MALFORMED)?;
                    }
                } else {
                    // Rejection or no-op: no second Init or status event.
                    patches = j.release(decision.id).map_err(map)?;
                    held = held.checked_sub(t.held).ok_or(status::MALFORMED)?;
                }
            }
            // An untracked pre-shadow proposal remains a legacy-only result.
        }
    }
    // Do not spend one admission hold on a different operation. If native
    // rent has consumed a hold, legacy no-send operations may still proceed.
    if !out.outbound_intents.is_empty() && reserve_left(input, &out)? < held {
        return Err(status::NOT_COVERED);
    }
    combine(input, prefix, &mut out, patches)?;
    Ok(out)
}

/// Shellnet one-time activation uses exactly the established first-provider
/// Init, without a Vote/PJ ticket. The callback returns the SHELL of a refused
/// Init; the Root takes it as any other untracked callback.
#[cfg(feature = "shellnet-hybrid")]
pub(crate) fn shellnet_bootstrap_provider(
    out: &mut common::Out,
    root: Address,
    provider: [u8; 32],
) -> u128 {
    let q = quote();
    out.send_with_callback(
        provider_address(root, &provider),
        0,
        common::shell(q.attachment),
        deploy_body(root, provider, Observation { revision: 1 }),
        q.receiver_fuel,
    );
    q.gross
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MiningRoot, State};
    use avm_contract_sdk::{decode_event_fields, decode_message_input, Contract, EventValue};
    use common::{
        avm,
        testing::{self, Call},
    };
    use tee_market_api::{MiningVoteInit, PROPOSAL_CREATION_ATTACHMENT, ROOT_FEE};
    const BAL: u128 = 2_000 * FEE_UNIT;
    const T0: u32 = 1_000_000;
    fn root() -> Address {
        k1::mining_root(&testing::shared())
    }
    fn fresh() -> Vec<u8> {
        let shared = testing::shared();
        let c = Call::new(
            avm(root()),
            Caller::Internal(avm(k1::multisig(&shared))),
            0,
            testing::envelope(
                shared.ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::shared_init(&shared),
            ),
            T0,
        );
        let mut s = crate::tests::legacy_initialized_state(&testing::state(&testing::init::<
            MiningRoot,
        >(c)));
        s.total_locked = 100;
        s.to_bytes()
    }
    fn tagged(mut legacy: Vec<u8>) -> Vec<u8> {
        legacy[0] = crate::ROLE_PROVIDER_SHADOW;
        legacy.extend(initial_footer());
        legacy
    }
    fn legacy(raw: &[u8]) -> Vec<u8> {
        let j = Journal::open(raw).unwrap();
        let mut b = raw[..j.start].to_vec();
        b[0] = crate::ROLE_CATALOG_MINING_ROOT | crate::ROLE_VOTES;
        b
    }
    fn address(n: u8) -> Address {
        k1::boosts(
            &testing::shared(),
            &k1::wallet(&testing::shared(), &[n; 32]),
        )
    }
    fn propose(endpoint: Vec<u8>) -> Call {
        let mut c = Call::new(
            avm(root()),
            Caller::Internal(avm(address(1))),
            method::ROOT_PROPOSE,
            Propose {
                amount: 1,
                request_id: 1,
                choice: tee_market_api::CHOICE_YES,
                wallet_key: [1; 32],
                endpoint,
                action: ACTION_ADMIT,
            }
            .to_body(),
            T0,
        );
        c.value = vec![
            (NACKL_CURRENCY_ID, 1),
            (SHELL_CURRENCY_ID, PROPOSAL_CREATION_ATTACHMENT),
        ];
        c.balance = vec![(NACKL_CURRENCY_ID, 100), (SHELL_CURRENCY_ID, BAL)];
        c.mode = StateOutputMode::DataPatchList;
        c
    }
    fn provider_endpoint(c: &Call) -> Option<[u8; 32]> {
        match c.method {
            method::ROOT_PROPOSE => Propose::from_body(&c.body)
                .ok()
                .map(|p| common::crypto::sha256(&p.endpoint)),
            method::ROOT_VOTE_DECIDED => MiningVoteDecision::from_body(&c.body)
                .ok()
                .filter(|d| d.accepted)
                .map(|d| common::crypto::sha256(&d.terms.endpoint)),
            _ => None,
        }
    }
    fn call(raw: &[u8], c: Call) -> MessageOutput {
        // Fresh proposal and accepted decision fixture: explicit authentic
        // empty history, not missing native read. Tests for readmission and
        // removal supply the actual admitted/removed history separately.
        if raw.first() == Some(&crate::ROLE_PROVIDER_SHADOW) {
            if let Some(hash) = provider_endpoint(&c) {
                return with_admission_history(raw, c, hash, 0);
            }
        }
        testing::call::<MiningRoot>(raw, c)
    }
    fn provider_read(
        raw: &[u8],
        c: &Call,
        provider: Address,
        hash: [u8; 32],
        events: u32,
    ) -> Vec<u8> {
        use tee_market_api::provider_admission::{self, Admission};
        let mut b = testing::raw_input(raw, c);
        let l = 260 + 2 + 20 * c.balance.len() + 4 + raw.len();
        let m = l + 4;
        let mut req = vec![1, 0, 0, 0];
        provider.encode(&mut req);
        provider_admission::EVENT_CLASS.encode(&mut req);
        let len = u32::from_le_bytes(b[l..m].try_into().unwrap());
        b[l..m].copy_from_slice(&(len + req.len() as u32).to_le_bytes());
        b[m + 1] |= 8;
        b.splice(m + 176..m + 176, req);
        b.truncate(b.len() - 4);
        let mut replies = vec![1, 0, 0, 0, 0, 0];
        (events as u16).encode(&mut replies);
        for i in 0..events {
            let a = Admission {
                provider: hash,
                revision: u64::from(i + 1),
                admitted: i % 2 == 0,
            };
            let fields = common::event_fields(&[(
                provider_admission::FIELD_NAME,
                EventValue::Data(a.to_bytes()),
            )]);
            replies.extend([0x41; 32]);
            (100 + u64::from(i)).encode(&mut replies);
            (T0 - 100 + i).encode(&mut replies);
            i.encode(&mut replies);
            provider_admission::EVENT_CLASS.encode(&mut replies);
            (provider_admission::EVENT_NAME.len() as u16).encode(&mut replies);
            1u16.encode(&mut replies);
            (fields.len() as u32).encode(&mut replies);
            replies.extend(provider_admission::EVENT_NAME.as_bytes());
            64u16.encode(&mut replies);
            provider.encode(&mut replies);
            replies.extend(fields);
        }
        (replies.len() as u32).encode(&mut b);
        b.extend(replies);
        b
    }
    fn with_admission_history(raw: &[u8], c: Call, hash: [u8; 32], events: u32) -> MessageOutput {
        let provider = provider_address(root(), &hash);
        let frame = provider_read(raw, &c, provider, hash, events);
        MiningRoot::process_message(decode_message_input(&frame).unwrap())
    }
    fn shadow_callback_frame(
        raw: &[u8],
        from: Address,
        handler: u64,
        code: u32,
        value: Vec<(u32, u128)>,
    ) -> Vec<u8> {
        let mut b = super::super::tests::callback_frame(raw, from, handler, code, value);
        // Later ordinary native receipt blocks: proposal ack precedes the
        // accepted decision, provider ack follows it and precedes its epoch.
        let (seq, time) = if handler & 0xffff == 1 {
            (2u32, T0 + 1)
        } else {
            (1235u32, T0 + tee_market_api::VOTE_PERIOD_S + 2)
        };
        b[12..16].copy_from_slice(&time.to_le_bytes());
        b[16..20].copy_from_slice(&seq.to_le_bytes());
        let msg_at = 260 + 2 + 20 + 4 + raw.len() + 4;
        b[msg_at + 40..msg_at + 44].copy_from_slice(&time.to_le_bytes());
        b
    }
    fn callback(
        raw: &[u8],
        from: Address,
        handler: u64,
        code: u32,
        value: Vec<(u32, u128)>,
    ) -> MessageOutput {
        let b = shadow_callback_frame(raw, from, handler, code, value);
        let i = decode_message_input(&b).unwrap();
        MiningRoot::process_message(i)
    }
    fn decision(proposal: &OutboundIntent, accepted: bool) -> Call {
        let body = &proposal.body;
        let id = u64::from_le_bytes(body[288..296].try_into().unwrap());
        let terms = MiningVoteInit::from_bytes(&body[296..]).unwrap();
        let mut c = Call::new(
            avm(root()),
            Caller::Internal(proposal.destination),
            method::ROOT_VOTE_DECIDED,
            MiningVoteDecision {
                terms,
                id,
                accepted,
                yes: 80,
                no: 1,
                supply: 100,
            }
            .to_body(),
            T0 + tee_market_api::VOTE_PERIOD_S + 1,
        );
        c.seq_no = 1234;
        c.value = vec![(SHELL_CURRENCY_ID, ROOT_FEE)];
        c.balance = vec![(SHELL_CURRENCY_ID, BAL)];
        c.mode = StateOutputMode::DataPatchList;
        c
    }
    fn check_ok(raw: &[u8], out: &MessageOutput) -> Vec<u8> {
        assert_eq!(out.status_code, 0, "{out:?}");
        let next = testing::applied(raw, out);
        Journal::open(&next).unwrap();
        next
    }

    #[cfg(feature = "system-mint")]
    #[test]
    fn ordinary_provider_history_and_fixed_counter_match_reference() {
        ordinary_provider_history(tagged(fresh()), 16, T0, "fresh");
        ordinary_provider_history(
            tagged(fresh()),
            tee_market_api::MAMABOARD_LEVELS as u8,
            T0,
            "fresh",
        );
    }

    #[cfg(feature = "system-mint")]
    fn ordinary_provider_history(raw0: Vec<u8>, occupied: u8, time0: u32, label: &str) {
        use avm_contract_sdk::{encode_mint_output, CurrencyAmount, MintContract};
        use std::{fs::File, io::Write};
        use tee_market_api::{
            EpochLevelUpdate, LevelUpdate, RewardConfig, TapInput, TapReward, REWARD_EPOCH_BLOCKS,
        };
        use tee_market_api::{
            Tap, BOOSTS_INIT_ROUTE, ROOT_CREDIT_REPLY_FUNDING, ROOT_GET_TAP_FUEL,
            ROOT_INITIAL_JOIN_FUEL, ROOT_LEVEL_TRANSITION_FUEL, ROOT_TAP_REWARD_FUEL,
        };
        let j = Journal::open(&raw0).unwrap();
        let initial = State::from_bytes(&raw0[..j.start]).unwrap();
        let shared = initial.shared;
        let root = k1::mining_root(&shared);
        let start = initial.epoch_start;
        let address = |n: u8| k1::boosts(&shared, &k1::wallet(&shared, &[n; 32]));
        let code = [0x41; 32];
        let mut files = std::env::var_os("ROOT_HOT_POPULATED_VECTORS").map(|path| {
            let path = std::path::PathBuf::from(path);
            (
                File::create(path.join(format!("{label}-populated-{occupied}-before.jsonl")))
                    .unwrap(),
                File::create(path.join(format!("{label}-populated-{occupied}-after.jsonl")))
                    .unwrap(),
            )
        });
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        // The eager oracle is the unchanged arithmetic/settlement. Normalize
        // only pending snapshot vs ready B and semantic role for comparison.
        let ready = |raw: &[u8]| {
            let j = Journal::open(raw).unwrap();
            let mut s = State::from_bytes(&raw[..j.start]).unwrap();
            for tap in &mut s.taps {
                tap.prepare().unwrap();
            }
            s.prep_mode = false;
            let mut b = s.to_bytes();
            #[cfg(feature = "shellnet-hybrid")]
            if crate::anchored_role(raw[0]) {
                b[0] = crate::ROLE_PROVIDER_ANCHORED;
            } else {
                b[0] = crate::ROLE_PROVIDER_SHADOW;
            }
            #[cfg(not(feature = "shellnet-hybrid"))]
            {
                b[0] = crate::ROLE_PROVIDER_SHADOW;
            }
            b.extend_from_slice(&raw[j.start..]);
            b
        };
        let check_prepared = |out: &MessageOutput, epochs: &[u64]| {
            let events: Vec<_> = out
                .event_intents
                .iter()
                .filter(|e| e.event_class == tee_market_api::ROOT_EPOCH_PREPARED_CLASS)
                .collect();
            if epochs.is_empty() {
                assert!(events.is_empty());
                return;
            }
            assert_eq!(events.len(), 1);
            let e = events[0];
            assert_eq!(e.kind, avm_contract_sdk::EventKind::Internal);
            assert_eq!(e.event_name, tee_market_api::event::ROOT_EPOCH_PREPARED);
            assert_eq!(e.topics, [root.0.to_vec()]);
            let data: Vec<u8> = epochs.iter().flat_map(|x| x.to_le_bytes()).collect();
            assert_eq!(
                e.fields_binary,
                common::event_fields(&[("epochs", avm_contract_sdk::EventValue::Data(data))])
            );
        };
        let mut deferred = Vec::new();
        let mut invoke = |state: &[u8],
                          name: &str,
                          from: Address,
                          method: u64,
                          body: Vec<u8>,
                          seq: u32,
                          time: u32,
                          reserve: u128,
                          value: u128,
                          cb: bool,
                          export: bool| {
            let mut c = Call::new(avm(root), Caller::Internal(avm(from)), method, body, time);
            c.seq_no = seq;
            // Provisional high fallback envelope for measurement only; the
            // final shared claim quote is selected from actual SDK receipts.
            let reserve = if method == method::ROOT_TAP_REWARD {
                16 * FEE_UNIT
            } else {
                reserve
            };
            c.fuel = reserve;
            // A normally funded work report may have no spare maintenance
            // treasury; it is still accepted and will be prepared at claim.
            let no_treasury =
                name == "populated-boundary-2" || name.starts_with("ordinary-size-pending-work-");
            c.balance = vec![(SHELL_CURRENCY_ID, if no_treasury { ROOT_FEE } else { BAL })];
            c.value = if value == 0 {
                vec![]
            } else {
                vec![(SHELL_CURRENCY_ID, value)]
            };
            // Exercise the runtime's two ordinary output modes on a coherent state.
            c.mode = StateOutputMode::DataPatchList;
            let mut bytes = testing::raw_input(state, &c);
            if cb {
                let l = 260 + 2 + 20 * c.balance.len() + 4 + state.len();
                let m = l + 4;
                let n = u32::from_le_bytes(bytes[l..m].try_into().unwrap());
                bytes[l..m].copy_from_slice(&(n + 8).to_le_bytes());
                bytes[m + 1] |= 4;
                bytes.splice(m + 176..m + 176, 1u64.to_le_bytes());
            }
            let i = decode_message_input(&bytes).unwrap();
            let (mut output, mints) = <MiningRoot as MintContract>::process_mint_message(i);
            assert_eq!(output.status_code, 0, "{name}");
            // New compact and already-authenticated legacy claim wires must
            // produce the same real per-portion floors, fallback and events.
            let compact_input = if method == method::ROOT_TAP_REWARD {
                let r = TapReward::from_body(&c.body).unwrap();
                let mut body =
                    TapReward::compact_body_header(r.epoch, r.wallet_key, r.portions.len())
                        .unwrap();
                for p in &r.portions {
                    p.level.encode(&mut body);
                    p.amount.encode(&mut body);
                    p.provider.encode(&mut body);
                }
                r.code.encode(&mut body);
                let mut compact = c.clone();
                compact.body = body;
                let raw = testing::raw_input(state, &compact);
                let (co, cm) = <MiningRoot as MintContract>::process_mint_message(
                    decode_message_input(&raw).unwrap(),
                );
                assert_eq!(
                    encode_mint_output(&co, &cm).unwrap(),
                    encode_mint_output(&output, &mints).unwrap()
                );
                Some(raw)
            } else {
                None
            };

            let mut next = testing::applied(state, &output);
            let ready_legacy_claim = if name == "populated-1024-portion-claim" {
                let prior = ready(state);
                let mut old = c.clone();
                old.fuel = 7_900_000_000;
                let raw = testing::raw_input(&prior, &old);
                let (o, m) = <MiningRoot as MintContract>::process_mint_message(
                    decode_message_input(&raw).unwrap(),
                );
                assert_eq!(o.status_code, 0);
                assert_eq!(m, mints);
                assert_eq!(testing::applied(&prior, &o), ready(&next));
                let data = encode_mint_output(&o, &m).unwrap();
                Some((raw, data))
            } else {
                None
            };

            if matches!(
                method,
                method::ROOT_GET_TAP
                    | method::ROOT_TAP_REWARD
                    | method::ROOT_LEVEL_TRANSITION
                    | method::ROOT_INITIAL_JOIN
            ) {
                let prior = ready(state);
                let j = Journal::open_borrowed(&prior).unwrap();
                let prefix = &prior[..j.start];
                let ref_input = MessageInput { state: &prior, ..i };
                let legacy = MessageInput { state: prefix, ..i };
                let mut minted = 0;
                let mut reference = crate::process_legacy(&legacy, &mut minted).unwrap();
                combine(&ref_input, prefix, &mut reference, vec![]).unwrap();
                let rmints = if minted == 0 {
                    Vec::new()
                } else {
                    vec![CurrencyAmount {
                        currency_id: NACKL_CURRENCY_ID,
                        amount: minted,
                    }]
                };
                assert_eq!(mints, rmints);
                let logical = ready(&next);
                assert_eq!(
                    logical,
                    testing::applied(&prior, &reference),
                    "{name}: business state"
                );
                if export {
                    if let Some((before, after)) = &mut files {
                        // Only the candidate raw input is replayed; the prior
                        // eager reference is a semantic oracle, not the same wire.
                        let enc0 = encode_mint_output(&reference, &rmints).unwrap();
                        let enc1 = encode_mint_output(&output, &mints).unwrap();
                        let budget = reserve * 1_000_000 / FEE_UNIT;
                        let shells = reserve.div_ceil(FEE_UNIT);
                        writeln!(
                            before,
                            r#"{{"name":"{name}","eager_reference":"{}"}}"#,
                            hex(&enc0)
                        )
                        .unwrap();
                        writeln!(after,r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true,"whole_preview_shells":{shells}}}"#,hex(&bytes),hex(&enc1)).unwrap();
                        if let Some((raw, data)) = &ready_legacy_claim {
                            writeln!(after,r#"{{"name":"{name}-old-ready","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":7900000,"output_cap":1048576,"direct":true,"whole_preview_shells":8}}"#,hex(raw),hex(data)).unwrap();
                        }
                        if let Some(raw) = &compact_input {
                            writeln!(after,r#"{{"name":"{name}-compact","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true,"whole_preview_shells":{shells}}}"#,hex(raw),hex(&enc1)).unwrap();
                        }
                    }
                }
                // Compare native output modes before removing the one new
                // maintenance intent from the business-effect comparison.
                let full = MessageInput {
                    required_state_output_mode: StateOutputMode::FullReplace,
                    ..i
                };
                let (out_full, mints_full) =
                    <MiningRoot as MintContract>::process_mint_message(full);
                let original_update = output.state_update.take();
                output.state_update = Some(StateUpdate::FullReplace(next.clone()));
                assert_eq!(
                    encode_mint_output(&out_full, &mints_full).unwrap(),
                    encode_mint_output(&output, &mints).unwrap()
                );
                output.state_update = original_update;
                let mut preparations = Vec::new();
                output.outbound_intents.retain(|m| {
                    if m.method_id == crate::hot_state::PREPARE_METHOD {
                        preparations.push(m.clone());
                        false
                    } else {
                        true
                    }
                });
                assert!(preparations.len() <= 1);
                for prep in &preparations {
                    let epochs: Vec<u64> = Vec::<u64>::from_body(&prep.body).unwrap();
                    let j = Journal::open(&next).unwrap();
                    let st = State::from_bytes(&next[..j.start]).unwrap();
                    let rows: Vec<&crate::TapEpoch> = epochs
                        .iter()
                        .map(|e| st.taps.iter().find(|r| r.epoch == *e).unwrap())
                        .collect();
                    assert!(rows.iter().all(|r| r.pending()));
                    let expected = match rows.as_slice() {
                        [_] => crate::hot_state::PREPARE_ONE_FUEL,
                        [a, b] if a.coefficients == b.coefficients => {
                            crate::hot_state::PREPARE_PAIR_SAME_FUEL
                        }
                        [_, _] => crate::hot_state::PREPARE_PAIR_DISTINCT_FUEL,
                        _ => panic!("only actual newly created one or two records"),
                    };
                    assert_eq!(prep.fuel_fee_shells, expected);
                }
                if no_treasury {
                    assert!(preparations.is_empty());
                }
                let prepared_claim: Vec<u64> = if method == method::ROOT_TAP_REWARD {
                    let claim = TapReward::from_body(&c.body).unwrap();
                    let old =
                        State::from_bytes(&state[..Journal::open(state).unwrap().start]).unwrap();
                    old.taps
                        .iter()
                        .filter(|t| t.epoch == claim.epoch && t.pending())
                        .map(|t| t.epoch)
                        .collect()
                } else {
                    vec![]
                };
                check_prepared(&output, &prepared_claim);
                output
                    .event_intents
                    .retain(|e| e.event_class != tee_market_api::ROOT_EPOCH_PREPARED_CLASS);
                let expected_reads: Vec<_> = output
                    .outbound_intents
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| {
                        matches!(
                            m.method_id,
                            method::BOOSTS_NACKL | method::BOOSTS_IDLE_CREDIT
                        )
                    })
                    .map(|(index, _)| avm_contract_sdk::EventReadEntry {
                        outbound_index: index as u32,
                        reads: vec![avm_contract_sdk::InternalEventReadRequest {
                            source: avm(root),
                            event_class: tee_market_api::ROOT_EPOCH_PREPARED_CLASS,
                        }],
                    })
                    .collect();
                assert_eq!(output.outbound_event_reads, expected_reads);
                output.outbound_event_reads.clear();
                output.state_update = Some(StateUpdate::FullReplace(logical.clone()));
                reference.state_update = Some(StateUpdate::FullReplace(logical));
                assert_eq!(
                    encode_mint_output(&output, &mints).unwrap(),
                    encode_mint_output(&reference, &rmints).unwrap(),
                    "{name}: business effects"
                );
                // Real ordering permutations: first epoch and large batch
                // claim reach Root before self prep. Delay those exact self
                // intents until the claim; all other preparations execute now.
                let delayed =
                    name == "populated-boundary-1" || name == "populated-idle-six-boundaries";
                if delayed {
                    assert_eq!(preparations.len(), 1);
                    deferred.append(&mut preparations);
                }
                if method == method::ROOT_TAP_REWARD {
                    preparations.append(&mut deferred);
                }
                for prep in preparations {
                    assert_eq!(prep.destination, avm(root));
                    assert!([
                        crate::hot_state::PREPARE_ONE_FUEL,
                        crate::hot_state::PREPARE_PAIR_SAME_FUEL,
                        crate::hot_state::PREPARE_PAIR_DISTINCT_FUEL
                    ]
                    .contains(&prep.fuel_fee_shells));
                    assert!(prep.extra.is_empty());
                    let mut call = Call::new(
                        avm(root),
                        Caller::Internal(avm(root)),
                        prep.method_id,
                        prep.body,
                        time,
                    );
                    call.seq_no = seq;
                    call.fuel = prep.fuel_fee_shells;
                    call.balance = vec![(SHELL_CURRENCY_ID, BAL)];
                    call.mode = StateOutputMode::DataPatchList;
                    let epochs = Vec::<u64>::from_body(&call.body).unwrap();
                    let prior =
                        State::from_bytes(&next[..Journal::open(&next).unwrap().start]).unwrap();
                    let pending: Vec<u64> = epochs
                        .into_iter()
                        .filter(|e| prior.taps.iter().any(|t| t.epoch == *e && t.pending()))
                        .collect();
                    let raw = testing::raw_input(&next, &call);
                    let (prepared, mints) = <MiningRoot as MintContract>::process_mint_message(
                        decode_message_input(&raw).unwrap(),
                    );
                    assert_eq!(prepared.status_code, 0);
                    assert!(mints.is_empty() && prepared.outbound_intents.is_empty());
                    check_prepared(&prepared, &pending);
                    assert_eq!(
                        prepared.event_intents.len(),
                        usize::from(!pending.is_empty())
                    );
                    let after = testing::applied(&next, &prepared);
                    assert_eq!(ready(&after), ready(&next));
                    if method == method::ROOT_TAP_REWARD {
                        assert_eq!(after, next, "late prep after claim is no-op");
                    }
                    if let Some((_, file)) = &mut files {
                        let enc = encode_mint_output(&prepared, &mints).unwrap();
                        let budget = call.fuel * 1_000_000 / FEE_UNIT;
                        let shells = call.fuel.div_ceil(FEE_UNIT);
                        writeln!(file,r#"{{"name":"{name}-actual-self","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{budget},"output_cap":1048576,"direct":true,"whole_preview_shells":{shells}}}"#,hex(&raw),hex(&enc)).unwrap();
                    }
                    next = after;
                }
            }
            next
        };
        let owner = k1::multisig(&shared);
        let mut reward = RewardConfig::genesis(time0);
        reward.reward_adjustment = 1_000_000_000_000;
        let mut s = invoke(
            &raw0,
            "configure",
            owner,
            method::ROOT_SET_PARAMS,
            reward.to_body(),
            start as u32 + 1,
            time0,
            16 * FEE_UNIT,
            0,
            false,
            false,
        );
        s = invoke(
            &s,
            "approve",
            owner,
            method::ROOT_SET_BOOSTS_CODES,
            vec![code].to_body(),
            start as u32 + 2,
            time0,
            16 * FEE_UNIT,
            0,
            false,
            false,
        );
        for n in 1..=occupied {
            s = invoke(
                &s,
                "join",
                address(n),
                method::ROOT_INITIAL_JOIN,
                [n; 32].to_body(),
                start as u32 + 3,
                time0,
                ROOT_INITIAL_JOIN_FUEL,
                ROOT_FEE + BOOSTS_INIT_ROUTE,
                false,
                false,
            );
            if n > 1 {
                s = invoke(
                    &s,
                    "level",
                    address(n),
                    method::ROOT_LEVEL_TRANSITION,
                    EpochLevelUpdate(LevelUpdate {
                        wallet_key: [n; 32],
                        join: false,
                        old_level: 0,
                        new_level: if occupied == 16 { (n - 1) * 6 } else { n - 1 },
                        unlocked: 0,
                        imported: 0,
                    })
                    .to_body(),
                    start as u32 + 4,
                    time0,
                    ROOT_LEVEL_TRANSITION_FUEL,
                    ROOT_FEE,
                    true,
                    false,
                );
            }
        }
        s = invoke(
            &s,
            "join-extra-ordinary",
            address(200),
            method::ROOT_INITIAL_JOIN,
            [200u8; 32].to_body(),
            start as u32 + 5,
            time0,
            ROOT_INITIAL_JOIN_FUEL,
            ROOT_FEE + BOOSTS_INIT_ROUTE,
            false,
            false,
        );
        let tap = |epoch, amount| {
            TapInput {
                epoch,
                amount,
                level: 0,
                wallet_key: [1; 32],
                provider: [9; 32],
                code,
            }
            .to_body()
        };
        for j in 1..=9u64 {
            let epoch = start + j * REWARD_EPOCH_BLOCKS;
            let seq = epoch as u32 + 10;
            let time = time0 + j as u32 * 300;
            s = invoke(
                &s,
                &format!("populated-boundary-{j}"),
                address(1),
                method::ROOT_GET_TAP,
                tap(epoch, 100),
                seq,
                time,
                ROOT_GET_TAP_FUEL,
                ROOT_FEE,
                false,
                true,
            );
            s = invoke(
                &s,
                &format!("populated-repeat-{j}"),
                address(1),
                method::ROOT_GET_TAP,
                tap(epoch, 100),
                seq + 1,
                time,
                ROOT_GET_TAP_FUEL,
                ROOT_FEE,
                false,
                true,
            );
            if j >= 3 {
                let old = epoch - 2 * REWARD_EPOCH_BLOCKS;
                let body = TapReward {
                    epoch: old,
                    wallet_key: [1; 32],
                    portions: vec![Tap {
                        epoch: old,
                        level: 0,
                        amount: 200,
                        provider: [9; 32],
                    }],
                    code,
                }
                .to_body();
                s = invoke(
                    &s,
                    &format!("populated-claim-{j}"),
                    address(1),
                    method::ROOT_TAP_REWARD,
                    body,
                    seq + 2,
                    time,
                    ROOT_TAP_REWARD_FUEL,
                    ROOT_CREDIT_REPLY_FUNDING,
                    false,
                    true,
                );
            }
        }
        let j = Journal::open(&s).unwrap();
        let final_state = State::from_bytes(&s[..j.start]).unwrap();
        assert_eq!(
            final_state.levels.iter().filter(|&&n| n > 0).count(),
            usize::from(occupied)
        );
        assert_eq!(final_state.taps.len(), 7);
        assert!(final_state.reward.reward_sum > 0);
        // The next actual report arrives after two idle epochs and refers to
        // work of the preceding, not-yet-reported epoch. The reference creates
        // the current and late record, freezes all crossed cuts and prunes the
        // same old items in order. A later real level move precedes the tap.
        let epoch = start + 12 * REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-gap-late",
            address(1),
            method::ROOT_GET_TAP,
            tap(epoch - REWARD_EPOCH_BLOCKS, 100),
            epoch as u32 + 10,
            time0 + 3600,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
        let epoch = start + 14 * REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-gap-transition",
            address(1),
            method::ROOT_LEVEL_TRANSITION,
            EpochLevelUpdate(LevelUpdate {
                wallet_key: [1; 32],
                join: false,
                old_level: 0,
                new_level: 1,
                unlocked: 0,
                imported: 0,
            })
            .to_body(),
            epoch as u32 + 10,
            time0 + 4200,
            ROOT_LEVEL_TRANSITION_FUEL,
            ROOT_FEE,
            true,
            true,
        );
        let current = |epoch| {
            TapInput {
                epoch,
                amount: 100,
                level: 1,
                wallet_key: [1; 32],
                provider: [9; 32],
                code,
            }
            .to_body()
        };
        s = invoke(
            &s,
            "populated-gap-after-transition",
            address(1),
            method::ROOT_GET_TAP,
            tap(epoch, 100),
            epoch as u32 + 11,
            time0 + 4200,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
        let old = start + 11 * REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-late-claim",
            address(1),
            method::ROOT_TAP_REWARD,
            TapReward {
                epoch: old,
                wallet_key: [1; 32],
                portions: vec![Tap {
                    epoch: old,
                    level: 0,
                    amount: 100,
                    provider: [9; 32],
                }],
                code,
            }
            .to_body(),
            epoch as u32 + 12,
            time0 + 4200,
            ROOT_TAP_REWARD_FUEL,
            ROOT_CREDIT_REPLY_FUNDING,
            false,
            true,
        );
        let epoch = start + 20 * REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-idle-six-boundaries",
            address(1),
            method::ROOT_GET_TAP,
            current(epoch),
            epoch as u32 + 10,
            time0 + 6000,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
        let j = Journal::open(&s).unwrap();
        let state = State::from_bytes(&s[..j.start]).unwrap();
        assert_eq!(state.epoch_start, epoch);
        assert_eq!(state.population.last().unwrap().epoch, epoch);
        assert_eq!(state.population.len(), crate::MAX_POPULATION_CUTS);
        // The declared claim packet cap is also an ordinary accumulated
        // report, not a population test: record its exact work in the same
        // epoch before claiming the independently rounded positive portions.
        let n = tee_market_api::MAX_CLAIM_PORTIONS;
        let amount = 100u128;
        let body = TapInput {
            epoch,
            amount: amount * n as u128,
            level: 1,
            wallet_key: [1; 32],
            provider: [9; 32],
            code,
        }
        .to_body();
        s = invoke(
            &s,
            "populated-batch-work",
            address(1),
            method::ROOT_GET_TAP,
            body,
            epoch as u32 + 11,
            time0 + 6000,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
        let next = epoch + 2 * REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-next-batch-epoch",
            address(1),
            method::ROOT_GET_TAP,
            current(next),
            next as u32 + 10,
            time0 + 6600,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
        let portions = (0..n)
            .map(|p| {
                let mut provider = [9; 32];
                provider[..4].copy_from_slice(&(p as u32).to_le_bytes());
                Tap {
                    epoch,
                    level: 1,
                    amount,
                    provider,
                }
            })
            .collect();
        let body = TapReward {
            epoch,
            wallet_key: [1; 32],
            portions,
            code,
        }
        .to_body();
        let before = State::from_bytes(&s[..Journal::open(&s).unwrap().start])
            .unwrap()
            .reward
            .reward_sum;
        s = invoke(
            &s,
            "populated-1024-portion-claim",
            address(1),
            method::ROOT_TAP_REWARD,
            body,
            next as u32 + 11,
            time0 + 6600,
            ROOT_TAP_REWARD_FUEL,
            ROOT_CREDIT_REPLY_FUNDING,
            false,
            true,
        );
        assert!(
            State::from_bytes(&s[..Journal::open(&s).unwrap().start])
                .unwrap()
                .reward
                .reward_sum
                > before
        );
        let move_epoch = start + 24 * REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-distinct-cut-move",
            address(1),
            method::ROOT_LEVEL_TRANSITION,
            EpochLevelUpdate(LevelUpdate {
                wallet_key: [1; 32],
                join: false,
                old_level: 1,
                new_level: 2,
                unlocked: 0,
                imported: 0,
            })
            .to_body(),
            move_epoch as u32 + 10,
            time0 + 7200,
            ROOT_LEVEL_TRANSITION_FUEL,
            ROOT_FEE,
            true,
            true,
        );
        let next = move_epoch + REWARD_EPOCH_BLOCKS;
        s = invoke(
            &s,
            "populated-distinct-two-cuts",
            address(1),
            method::ROOT_GET_TAP,
            current(move_epoch),
            next as u32 + 10,
            time0 + 7500,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
        let state = State::from_bytes(&s[..Journal::open(&s).unwrap().start]).unwrap();
        let a = state.taps.iter().find(|t| t.epoch == move_epoch).unwrap();
        let b = state.taps.iter().find(|t| t.epoch == next).unwrap();
        assert_ne!(a.coefficients, b.coefficients);

        // Intermediate one-level claim sizes use genuinely recorded work.
        // In the pending lane the Root lacks spare preparation treasury,
        // but the funded claim settles at its original arrival as usual.
        let mut size_state = s.clone();
        let mut size_epoch = next;
        let mut size_time = time0 + 7500;
        for n in [300usize, 600] {
            for prepared in [false, true] {
                let lane = if prepared { "ready" } else { "pending" };
                size_epoch += REWARD_EPOCH_BLOCKS;
                size_time += 300;
                let epoch = size_epoch;
                let portions: Vec<Tap> = (0..n)
                    .map(|p| {
                        let mut provider = [9; 32];
                        provider[..4].copy_from_slice(&(p as u32).to_le_bytes());
                        Tap {
                            epoch,
                            level: 2,
                            amount: 10 + (p % 97) as u128,
                            provider,
                        }
                    })
                    .collect();
                let amount = portions.iter().map(|p| p.amount).sum();
                size_state = invoke(
                    &size_state,
                    &format!("ordinary-size-{lane}-work-{n}"),
                    address(1),
                    method::ROOT_GET_TAP,
                    TapInput {
                        epoch,
                        amount,
                        level: 2,
                        wallet_key: [1; 32],
                        provider: [9; 32],
                        code,
                    }
                    .to_body(),
                    epoch as u32 + 10,
                    size_time,
                    ROOT_GET_TAP_FUEL,
                    ROOT_FEE,
                    false,
                    true,
                );
                let prior =
                    State::from_bytes(&size_state[..Journal::open(&size_state).unwrap().start])
                        .unwrap();
                assert_eq!(
                    prior
                        .taps
                        .iter()
                        .find(|t| t.epoch == epoch)
                        .unwrap()
                        .pending(),
                    !prepared
                );
                size_epoch += 2 * REWARD_EPOCH_BLOCKS;
                size_time += 600;
                size_state = invoke(
                    &size_state,
                    &format!("ordinary-size-{lane}-claim-{n}"),
                    address(1),
                    method::ROOT_TAP_REWARD,
                    TapReward {
                        epoch,
                        wallet_key: [1; 32],
                        portions,
                        code,
                    }
                    .to_body(),
                    size_epoch as u32 + 9,
                    size_time,
                    ROOT_TAP_REWARD_FUEL,
                    ROOT_CREDIT_REPLY_FUNDING,
                    false,
                    true,
                );
                let after =
                    State::from_bytes(&size_state[..Journal::open(&size_state).unwrap().start])
                        .unwrap();
                assert!(after.reward.reward_sum > prior.reward.reward_sum);
            }
        }

        // Book revenue is a native credit, not a population or journal
        // change. Use the actual populated state produced above, not a
        // separately manufactured storage image.
        let book = k1::book(
            &shared,
            &tee_market_api::ModelName::new(b"model").unwrap(),
            0,
        );
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            let mut receive = Call::new(
                avm(root),
                Caller::Internal(avm(book)),
                method::RECEIVE,
                tee_market_api::RECEIVE_BODY.to_vec(),
                time0 + 7500,
            );
            receive.seq_no = next as u32 + 11;
            receive.mode = mode;
            receive.fuel = 32 * FEE_UNIT;
            receive.value = vec![(SHELL_CURRENCY_ID, ROOT_FEE)];
            receive.balance = vec![(SHELL_CURRENCY_ID, BAL)];
            let raw = testing::raw_input(&s, &receive);
            let (output, mints) = <MiningRoot as MintContract>::process_mint_message(
                decode_message_input(&raw).unwrap(),
            );
            assert_eq!(output.status_code, 0);
            assert!(
                mints.is_empty()
                    && output.outbound_intents.is_empty()
                    && output.callback_intents.is_empty()
                    && output.event_intents.is_empty()
            );
            assert_eq!(testing::applied(&s, &output), s);
            assert_eq!(
                output.state_update,
                Some(match mode {
                    StateOutputMode::FullReplace => StateUpdate::FullReplace(s.clone()),
                    StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
                })
            );
        }

        // The next ordinary call can arrive after a quiet period. Each
        // independent branch starts from this same genuinely recorded state
        // and must retain the original eager-reference state/effect parity.
        let quiet = next + 7 * REWARD_EPOCH_BLOCKS;
        let quiet_time = time0 + 7500 + 7 * 300;
        let _ = invoke(
            &s,
            "quiet7-join",
            address(202),
            method::ROOT_INITIAL_JOIN,
            [202u8; 32].to_body(),
            quiet as u32 + 10,
            quiet_time,
            ROOT_INITIAL_JOIN_FUEL,
            ROOT_FEE + BOOSTS_INIT_ROUTE,
            false,
            true,
        );
        let _ = invoke(
            &s,
            "quiet7-level",
            address(1),
            method::ROOT_LEVEL_TRANSITION,
            EpochLevelUpdate(LevelUpdate {
                wallet_key: [1; 32],
                join: false,
                old_level: 2,
                new_level: 3,
                unlocked: 0,
                imported: 0,
            })
            .to_body(),
            quiet as u32 + 10,
            quiet_time,
            ROOT_LEVEL_TRANSITION_FUEL,
            ROOT_FEE,
            true,
            true,
        );
        let _ = invoke(
            &s,
            "quiet7-tap",
            address(1),
            method::ROOT_GET_TAP,
            TapInput {
                epoch: quiet - REWARD_EPOCH_BLOCKS,
                amount: 100,
                level: 2,
                wallet_key: [1; 32],
                provider: [9; 32],
                code,
            }
            .to_body(),
            quiet as u32 + 10,
            quiet_time,
            ROOT_GET_TAP_FUEL,
            ROOT_FEE,
            false,
            true,
        );
    }

    #[test]
    fn owner_code_upgrade_preserves_provider_state_and_pending_reserve() {
        let raw = tagged(fresh());
        let proposal = call(
            &raw,
            propose(b"https://upgrade-pending.example/v1".to_vec()),
        );
        let raw = check_ok(&raw, &proposal);
        assert!(Journal::open(&raw).unwrap().footer.held > 0);
        let mut body = b"ACUG".to_vec();
        body.extend([33; 32]);
        body.extend([44; 32]);
        body.extend([0; 4]);
        let owner = k1::multisig(&testing::shared());
        let make_call = |sender, mode, body: Vec<u8>| {
            let mut c = Call::new(
                avm(root()),
                Caller::Internal(avm(sender)),
                method::CODE_UPGRADE,
                body,
                T0,
            );
            c.mode = mode;
            c.value = vec![(SHELL_CURRENCY_ID, ROOT_FEE)];
            c.balance = vec![(SHELL_CURRENCY_ID, BAL)];
            c
        };
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            let output = call(&raw, make_call(owner, mode, body.clone()));
            assert_eq!(output.status_code, 0);
            let upgrade = output.code_upgrade_intent.as_ref().unwrap();
            assert_eq!(upgrade.target_selected_code_id, [33; 32]);
            assert_eq!(upgrade.expected_code_hash, [44; 32]);
            assert_eq!(testing::applied(&raw, &output), raw);
            assert!(output.outbound_intents.is_empty());
            assert!(output.callback_intents.is_empty());
            assert_eq!(output.event_intents.len(), 1);
            let rejected = call(&raw, make_call(address(1), mode, body.clone()));
            assert_eq!(rejected.status_code, status::UNAUTHORIZED);
            assert!(rejected.code_upgrade_intent.is_none());
            let mut invalid = body.clone();
            invalid[68] = 1;
            let bad = call(&raw, make_call(owner, mode, invalid));
            assert_eq!(bad.status_code, status::MALFORMED);
            assert!(bad.code_upgrade_intent.is_none());
            let mut locked = raw.clone();
            locked[1 + 32 + k1::IDS_LEN] = 1;
            let refused = call(&locked, make_call(owner, mode, body.clone()));
            assert_eq!(refused.status_code, status::UNAUTHORIZED);
            assert!(refused.code_upgrade_intent.is_none());
        }
        let mut old = fresh();
        old[0] = crate::ROLE_PROVIDER_SHADOW;
        let rejected = call(&old, make_call(owner, StateOutputMode::DataPatchList, body));
        assert_ne!(rejected.status_code, 0);
        assert!(rejected.code_upgrade_intent.is_none());
    }

    #[test]
    fn tagged_authority_requires_actual_event_read_not_legacy_fallback() {
        let raw = tagged(fresh());
        let c = propose(b"https://unknown-provider.example/v1".to_vec());
        let missing = testing::call::<MiningRoot>(&raw, c.clone());
        assert_eq!(missing.status_code, status::NOT_READY);
        assert!(missing.state_update.is_none() && missing.outbound_intents.is_empty());
        let mut malformed = raw.clone();
        let offset = malformed.len() - super::super::FOOT;
        malformed[offset] ^= 1;
        let denied = call(&malformed, c);
        assert_ne!(denied.status_code, 0);
        assert!(denied.state_update.is_none() && denied.outbound_intents.is_empty());
    }
    #[test]
    fn early_yes_decision_applies_current_root_population_and_normal_ticket() {
        let raw = tagged(fresh());
        let p = call(&raw, propose(b"https://provider-one.example/v1".to_vec()));
        let raw = check_ok(&raw, &p);
        let proposal = p.outbound_intents[0].clone();
        let ack = callback(
            &raw,
            common::addr(proposal.destination),
            p.callback_intents[0].handler_method_id,
            0,
            vec![],
        );
        let raw = check_ok(&raw, &ack);
        let mut c = decision(&proposal, true);
        let mut d: MiningVoteDecision = MiningVoteDecision::from_body(&c.body).unwrap();
        // A legitimate newer Root custody value can differ from the ring
        // precheck and still have the same proven absolute YES majority.
        d.supply = 90;
        c.body = d.to_body();
        c.method = method::ROOT_VOTE_EARLY_DECIDED;
        c.time = T0 + 2;
        c.seq_no = 3;
        c.fuel = tee_market_api::provider_funding::DECISION_RECEIVER_FUEL;
        let hash =
            provider_endpoint(&c).unwrap_or_else(|| common::crypto::sha256(&d.terms.endpoint));
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            c.mode = mode;
            let mut frame = provider_read(&raw, &c, provider_address(root(), &hash), hash, 0);
            let l = 260 + 2 + 20 * c.balance.len() + 4 + raw.len();
            let m = l + 4;
            let n = u32::from_le_bytes(frame[l..m].try_into().unwrap());
            frame[l..m].copy_from_slice(&(n + 8).to_le_bytes());
            frame[m + 1] |= 4;
            frame.splice(m + 176..m + 176, 1u64.to_le_bytes());
            let input = decode_message_input(&frame).unwrap();
            assert!(input.message.has_callback_request());
            let out = MiningRoot::process_message(input);
            let next = check_ok(&raw, &out);
            assert_eq!(
                tee_market_api::VotePopulation::from_body(&out.callback_result_body).unwrap(),
                tee_market_api::VotePopulation {
                    id: d.id,
                    locked: 100
                }
            );
            let decided = out
                .event_intents
                .iter()
                .find(|e| e.event_name == tee_market_api::event::ROOT_DECIDED)
                .unwrap();
            assert_eq!(testing::field(decided, "supply"), Some(100u128));
            let j = Journal::open(&next).unwrap();
            let t = j.locate(d.id).unwrap().1;
            assert_eq!(t.stage, Stage::Deploying);
            assert_eq!(j.footer.held, 0);
            assert_eq!(out.outbound_intents.len(), 1);
            assert_eq!(
                common::addr(out.outbound_intents[0].destination),
                t.provider
            );
            assert_eq!(out.callback_intents[0].handler_method_id, t.handler());
            if let Ok(path) = std::env::var("ROOT_EARLY_POSITIVE_VECTORS") {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .unwrap();
                let hex = |b: &[u8]| {
                    b.iter()
                        .map(|x| alloc::format!("{x:02x}"))
                        .collect::<alloc::string::String>()
                };
                let bytes = avm_contract_sdk::encode_message_output(&out).unwrap();
                writeln!(file,r#"{{"name":"early-yes-{mode:?}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":36000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"36","route":"paid","remainder":"burn"}}}}"#,hex(&frame),hex(&bytes)).unwrap();
            }
        }
    }

    #[test]
    fn first_admit_shadow_preserves_proposal_custody_and_emits_atomic_native_init() {
        let initial = fresh();
        let raw = tagged(initial.clone());
        let endpoint = b"https://provider-one.example/v1".to_vec();
        let c = propose(endpoint.clone());
        let old = call(&initial, c.clone());
        assert_eq!(old.status_code, 0);
        assert!(old.callback_intents.is_empty());
        let new = call(&raw, c);
        let mut s = check_ok(&raw, &new);
        assert_eq!(new.outbound_intents, old.outbound_intents);
        assert_eq!(new.event_intents, old.event_intents);
        assert_eq!(legacy(&s), testing::applied(&initial, &old));
        let proposal = new.outbound_intents[0].clone();
        let owner = common::addr(proposal.destination);
        let h = new.callback_intents[0].handler_method_id;
        let j = Journal::open(&s).unwrap();
        assert_eq!(j.footer.held, quote().gross);
        assert_eq!(j.locate(1).unwrap().1.stage, Stage::Proposal);
        let ack = callback(&s, owner, h, 0, vec![]);
        s = check_ok(&s, &ack);
        assert_eq!(
            Journal::open(&s).unwrap().locate(1).unwrap().1.stage,
            Stage::Open
        );
        let prior = legacy(&s);
        let c = decision(&proposal, true);
        let expected = call(&prior, c.clone());
        assert_eq!(expected.status_code, 0);
        let now = call(&s, c);
        let next = check_ok(&s, &now);
        let mut expected_state = State::from_bytes(&testing::applied(&prior, &expected)).unwrap();
        assert_eq!(expected_state.votes.listed.len(), 1);
        expected_state.votes.listed.clear();
        // Provider mode no longer replicates the legacy eligibility list/event.
        assert_eq!(legacy(&next), expected_state.to_bytes());
        assert_eq!(now.event_intents.len() + 1, expected.event_intents.len());
        assert_eq!(now.event_intents[0], expected.event_intents[0]);
        assert_eq!(now.callback_result_body, expected.callback_result_body);
        let j = Journal::open(&next).unwrap();
        let t = j.locate(1).unwrap().1;
        assert_eq!(t.stage, Stage::Deploying);
        assert_eq!(j.footer.held, 0);
        let provider = provider_address(root(), &common::crypto::sha256(&endpoint));
        assert_eq!(t.provider, provider);
        assert_eq!(now.outbound_intents.len(), 1);
        let deploy = &now.outbound_intents[0];
        assert_eq!(common::addr(deploy.destination), provider);
        assert_eq!(deploy.method_id, 0);
        assert_eq!(shell_value(deploy), 12 * FEE_UNIT);
        assert_eq!(deploy.fuel_fee_shells, FEE_UNIT);
        assert_eq!(now.callback_intents[0].handler_method_id, t.handler());
        assert_eq!(&deploy.body[8..40], &SELECTED);
        let len = u16::from_le_bytes(deploy.body[284..286].try_into().unwrap()) as usize;
        let fields = decode_event_fields(&deploy.body[deploy.body.len() - len..]).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "observation");
        assert_eq!(
            fields[0].value,
            EventValue::Data(observation_body(t.observation, ACTION_ADMIT, 1))
        );
        let ack = callback(&next, provider, t.handler(), 0, vec![]);
        let s = check_ok(&next, &ack);
        assert!(Journal::open(&s).unwrap().locate(1).is_err());
        assert_eq!(Journal::open(&s).unwrap().footer.count, 0);
        assert_eq!(legacy(&s), legacy(&next));
        assert_ne!(
            callback(&s, provider, t.handler(), 0, vec![]).status_code,
            0
        );
        assert!(State::from_bytes(&legacy(&s))
            .unwrap()
            .votes
            .listed
            .is_empty());
    }
    #[test]
    fn rejection_or_proposal_failure_releases_only_hold_and_legacy_can_continue() {
        let raw = tagged(fresh());
        let out = call(&raw, propose(b"https://provider-one.example/v1".to_vec()));
        let s = check_ok(&raw, &out);
        let proposal = out.outbound_intents[0].clone();
        let h = out.callback_intents[0].handler_method_id;
        let failure = callback(
            &s,
            common::addr(proposal.destination),
            h,
            63,
            vec![(NACKL_CURRENCY_ID, 1), (SHELL_CURRENCY_ID, FEE_UNIT)],
        );
        let next = check_ok(&s, &failure);
        assert_eq!(legacy(&next), legacy(&s));
        assert_eq!(Journal::open(&next).unwrap().footer.held, 0);
        assert_eq!(State::from_bytes(&legacy(&next)).unwrap().total_locked, 100);
        let success = callback(&s, common::addr(proposal.destination), h, 0, vec![]);
        let s = check_ok(&s, &success);
        let prior = legacy(&s);
        let c = decision(&proposal, false);
        let expected = call(&prior, c.clone());
        let actual = call(&s, c);
        let next = check_ok(&s, &actual);
        assert_eq!(legacy(&next), testing::applied(&prior, &expected));
        assert_eq!(actual.outbound_intents, expected.outbound_intents);
        assert_eq!(Journal::open(&next).unwrap().footer.held, 0);
    }
    #[test]
    fn provider_failure_retains_original_accepted_observation_without_second_debit() {
        let raw = tagged(fresh());
        let out = call(&raw, propose(b"https://provider-one.example/v1".to_vec()));
        let s = check_ok(&raw, &out);
        let proposal = out.outbound_intents[0].clone();
        let h = out.callback_intents[0].handler_method_id;
        let s = check_ok(
            &s,
            &callback(&s, common::addr(proposal.destination), h, 0, vec![]),
        );
        let out = call(&s, decision(&proposal, true));
        let s = check_ok(&s, &out);
        let t = Journal::open(&s).unwrap().locate(1).unwrap().1;
        let returned = quote().gross - tee_market_api::INIT_FEE;
        let failure = callback(
            &s,
            t.provider,
            t.handler(),
            63,
            vec![(SHELL_CURRENCY_ID, returned)],
        );
        let n = check_ok(&s, &failure);
        let j = Journal::open(&n).unwrap();
        let next = j.locate(1).unwrap().1;
        assert_eq!(
            (next.stage, next.held, next.observation),
            (Stage::Deficit, returned, t.observation)
        );
        assert_eq!(j.footer.held, returned);
        assert_eq!(legacy(&n), legacy(&s));
        assert!(failure.outbound_intents.is_empty());
        assert_ne!(
            callback(&n, t.provider, t.handler(), 0, vec![]).status_code,
            0
        );
    }
    #[test]
    fn exceptional_native_retry_requires_exact_owner_and_existing_free_fee_balance() {
        let endpoint = b"https://provider-one.example/v1".to_vec();
        let raw = tagged(fresh());
        let out = call(&raw, propose(endpoint.clone()));
        let s = check_ok(&raw, &out);
        let proposal = out.outbound_intents[0].clone();
        let s = check_ok(
            &s,
            &callback(
                &s,
                common::addr(proposal.destination),
                out.callback_intents[0].handler_method_id,
                0,
                vec![],
            ),
        );
        let out = call(&s, decision(&proposal, true));
        let s = check_ok(&s, &out);
        let t = Journal::open(&s).unwrap().locate(1).unwrap().1;
        let s = check_ok(
            &s,
            &callback(
                &s,
                t.provider,
                t.handler(),
                63,
                vec![(SHELL_CURRENCY_ID, FEE_UNIT)],
            ),
        );
        let mut c = Call::new(
            avm(root()),
            Caller::Internal(avm(k1::multisig(&testing::shared()))),
            RETRY,
            (1u64, (common::crypto::sha256(&endpoint), 10 * FEE_UNIT)).to_body(),
            T0,
        );
        c.mode = StateOutputMode::DataPatchList;
        c.balance = vec![(SHELL_CURRENCY_ID, 23 * FEE_UNIT - 1)];
        assert_eq!(call(&s, c.clone()).status_code, status::NOT_COVERED);
        c.balance = vec![(SHELL_CURRENCY_ID, 23 * FEE_UNIT)];
        let mut wrong = c.clone();
        wrong.from = Caller::Internal(avm(address(1)));
        assert_eq!(call(&s, wrong).status_code, status::UNAUTHORIZED);
        let retry = call(&s, c);
        let next = check_ok(&s, &retry);
        let again = Journal::open(&next).unwrap().locate(1).unwrap().1;
        assert_eq!(again.attempt, t.attempt + 1);
        assert_eq!(again.observation, t.observation);
        assert_eq!(again.quote.gross, 23 * FEE_UNIT);
        assert_eq!(shell_value(&retry.outbound_intents[0]), 20 * FEE_UNIT);
        assert_eq!(
            common::addr(retry.outbound_intents[0].destination),
            t.provider
        );
        let done = check_ok(
            &next,
            &callback(&next, t.provider, again.handler(), 0, vec![]),
        );
        assert_eq!(Journal::open(&done).unwrap().footer.count, 0);
    }
    #[test]
    fn readmission_wire_reuses_original_observation_and_no_second_init_is_emitted() {
        let endpoint = b"https://provider-one.example/v1".to_vec();
        let hash = common::crypto::sha256(&endpoint);
        let raw = tagged(fresh());
        let out = with_admission_history(&raw, propose(endpoint), hash, 2);
        let s = check_ok(&raw, &out);
        let proposal = out.outbound_intents[0].clone();
        let s = check_ok(
            &s,
            &callback(
                &s,
                common::addr(proposal.destination),
                out.callback_intents[0].handler_method_id,
                0,
                vec![],
            ),
        );
        let out = with_admission_history(&s, decision(&proposal, true), hash, 2);
        let n = check_ok(&s, &out);
        assert_eq!(out.outbound_intents.len(), 1);
        let t = Journal::open(&n).unwrap().locate(1).unwrap().1;
        assert_eq!(t.observation.revision, 3);
        assert_eq!(t.quote, update_quote());
        assert_eq!(t.held, 0);
        let update = &out.outbound_intents[0];
        assert_eq!(common::addr(update.destination), t.provider);
        assert_eq!(update.method_id, 0xba3f38f985ad4b24);
        assert_eq!(shell_value(update), 2 * FEE_UNIT);
        assert_eq!(update.fuel_fee_shells, 2 * FEE_UNIT);
        assert_eq!(
            update.body,
            observation_body(t.observation, ACTION_ADMIT, 3)
        );
        assert!(update_body(t.observation, ACTION_ADMIT, 1).is_err());
        assert_eq!(Journal::open(&n).unwrap().footer.held, 0);
        assert!(State::from_bytes(&legacy(&n))
            .unwrap()
            .votes
            .listed
            .is_empty());
        let done = check_ok(&n, &callback(&n, t.provider, t.handler(), 0, vec![]));
        assert_eq!(Journal::open(&done).unwrap().footer.count, 0);
    }
    #[test]
    fn removal_publishes_one_ordered_update_and_releases_native_hold() {
        let endpoint = b"https://provider-one.example/v1".to_vec();
        let hash = common::crypto::sha256(&endpoint);
        let raw = tagged(fresh());
        let mut c = propose(endpoint);
        let mut proposal_args = Propose::from_body(&c.body).unwrap();
        proposal_args.action = tee_market_api::ACTION_REMOVE;
        c.body = proposal_args.to_body();
        let out = with_admission_history(&raw, c, hash, 1);
        let s = check_ok(&raw, &out);
        let proposal = out.outbound_intents[0].clone();
        let s = check_ok(
            &s,
            &callback(
                &s,
                common::addr(proposal.destination),
                out.callback_intents[0].handler_method_id,
                0,
                vec![],
            ),
        );
        let out = with_admission_history(&s, decision(&proposal, true), hash, 1);
        let n = check_ok(&s, &out);
        let t = Journal::open(&n).unwrap().locate(1).unwrap().1;
        assert_eq!(t.observation.revision, 2);
        assert_eq!(t.quote, update_quote());
        assert_eq!(out.outbound_intents.len(), 1);
        let update = &out.outbound_intents[0];
        assert_eq!(common::addr(update.destination), t.provider);
        assert_eq!(update.method_id, 0xba3f38f985ad4b24);
        assert_eq!(shell_value(update), 2 * FEE_UNIT);
        assert_eq!(
            update.body,
            observation_body(t.observation, tee_market_api::ACTION_REMOVE, 2)
        );
        let done = check_ok(&n, &callback(&n, t.provider, t.handler(), 0, vec![]));
        assert_eq!(Journal::open(&done).unwrap().footer.count, 0);
    }
    #[test]
    fn underfunded_accepted_admission_keeps_legacy_decision_and_entire_hold() {
        let raw = tagged(fresh());
        let out = call(&raw, propose(b"https://provider-one.example/v1".to_vec()));
        let s = check_ok(&raw, &out);
        let proposal = out.outbound_intents[0].clone();
        let s = check_ok(
            &s,
            &callback(
                &s,
                common::addr(proposal.destination),
                out.callback_intents[0].handler_method_id,
                0,
                vec![],
            ),
        );
        let mut c = decision(&proposal, true);
        c.balance = vec![(SHELL_CURRENCY_ID, quote().gross - 1)];
        let prior = legacy(&s);
        let expected = call(&prior, c.clone());
        let out = call(&s, c);
        let n = check_ok(&s, &out);
        let mut expected_state = State::from_bytes(&testing::applied(&prior, &expected)).unwrap();
        expected_state.votes.listed.clear();
        assert_eq!(legacy(&n), expected_state.to_bytes());
        assert!(out.outbound_intents.is_empty());
        let j = Journal::open(&n).unwrap();
        let t = j.locate(1).unwrap().1;
        assert_eq!(t.stage, Stage::Held);
        assert_eq!(t.held, quote().gross);
        assert_eq!(j.footer.held, quote().gross);
    }
    #[test]
    fn export_staged_root_ordinary_native_vectors() {
        use std::{fs::File, io::Write};
        let Ok(path) = std::env::var("ROOT_SHADOW_VECTORS") else {
            return;
        };
        let mut target = File::create(path).unwrap();
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| alloc::format!("{x:02x}"))
                .collect::<alloc::string::String>()
        };
        let mut emit = |name: &str, b: Vec<u8>, fuel: u32, reserve: u32| {
            let i = decode_message_input(&b).unwrap();
            let out = MiningRoot::process_message(i);
            assert_eq!(out.status_code, 0, "{out:?}");
            let encoded = avm_contract_sdk::encode_message_output(&out).unwrap();
            writeln!(target,"{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":{fuel},\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"{reserve}\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&b),hex(&encoded)).unwrap();
            eprintln!(
                "{name}: guest input {} bytes, output {} bytes",
                b.len(),
                encoded.len()
            );
            out
        };
        let raw = tagged(fresh());
        let c = propose(b"https://provider-one.example/v1".to_vec());
        let out = emit(
            "root-shadow-propose",
            provider_read(
                &raw,
                &c,
                provider_address(root(), &provider_endpoint(&c).unwrap()),
                provider_endpoint(&c).unwrap(),
                0,
            ),
            8_000_000,
            8,
        );
        let s = check_ok(&raw, &out);
        let p = out.outbound_intents[0].clone();
        let h = out.callback_intents[0].handler_method_id;
        let a = emit(
            "root-shadow-proposal-ack",
            shadow_callback_frame(&s, common::addr(p.destination), h, 0, vec![]),
            1_000_000,
            1,
        );
        let s = check_ok(&s, &a);
        let decision_call = decision(&p, true);
        let hash = provider_endpoint(&decision_call).unwrap();
        let d = emit(
            "root-shadow-first-admit",
            provider_read(&s, &decision_call, provider_address(root(), &hash), hash, 0),
            8_000_000,
            8,
        );
        let s = check_ok(&s, &d);
        let t = Journal::open(&s).unwrap().locate(1).unwrap().1;
        let a = emit(
            "root-shadow-provider-ack",
            shadow_callback_frame(&s, t.provider, t.handler(), 0, vec![]),
            1_000_000,
            1,
        );
        let n = check_ok(&s, &a);
        assert!(Journal::open(&n).unwrap().locate(1).is_err());
        assert_eq!(Journal::open(&n).unwrap().footer.count, 0);
        let f = emit(
            "root-shadow-provider-deficit",
            shadow_callback_frame(
                &s,
                t.provider,
                t.handler(),
                63,
                vec![(SHELL_CURRENCY_ID, quote().gross - tee_market_api::INIT_FEE)],
            ),
            1_000_000,
            1,
        );
        let n = check_ok(&s, &f);
        assert_eq!(
            Journal::open(&n).unwrap().locate(1).unwrap().1.stage,
            Stage::Deficit
        );
    }
    #[test]
    fn fresh_full_physical_journal_settles_and_rejects_growth_without_custody_changes() {
        use super::super::{Footer, CAP, FOOT, RECORD};
        use std::{fs::File, io::Write};
        let shared = testing::shared();
        let root = k1::mining_root(&shared);
        let c = Call::new(
            avm(root),
            Caller::Internal(avm(k1::multisig(&shared))),
            0,
            testing::envelope(
                shared.ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::shared_init(&shared),
            ),
            T0 - 2_000,
        );
        let out = testing::init::<MiningRoot>(c);
        assert_eq!(out.status_code, 0);
        let initial = testing::state(&out);
        assert_eq!(initial[0], crate::ROLE_PROVIDER_SHADOW);
        let j = Journal::open(&initial).unwrap();
        let base = State::from_bytes(&initial[..j.start]).unwrap();
        let mut target =
            std::env::var_os("ROOT_PHYSICAL_REGRESSION_VECTORS").map(|p| File::create(p).unwrap());
        let hex = |b: &[u8]| {
            b.iter()
                .map(|x| alloc::format!("{x:02x}"))
                .collect::<alloc::string::String>()
        };
        let mut emit = |name: &str, b: Vec<u8>, reserve: u32, expected: u32| {
            let out = MiningRoot::process_message(decode_message_input(&b).unwrap());
            assert_eq!(out.status_code, expected, "{out:?}");
            if let Some(target) = &mut target {
                let enc = avm_contract_sdk::encode_message_output(&out).unwrap();
                let fuel = reserve * 1_000_000;
                writeln!(target,r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":{fuel},"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"{reserve}","route":"paid","remainder":"burn"}}}}"#,hex(&b),hex(&enc)).unwrap();
            }
            out
        };
        let frame =
            |raw: &[u8], from: Address, handler: u64, code: u32, value: Vec<(u32, u128)>| {
                let mut c = Call::new(
                    avm(root),
                    Caller::Internal(avm(from)),
                    handler,
                    vec![],
                    T0 + tee_market_api::VOTE_PERIOD_S + 2,
                );
                c.seq_no = 9001;
                c.fuel = CALLBACK_FEE;
                c.value = value;
                c.balance = vec![(SHELL_CURRENCY_ID, BAL)];
                c.mode = StateOutputMode::DataPatchList;
                let mut b = testing::raw_input(raw, &c);
                let l = 260 + 2 + 20 * c.balance.len() + 4 + raw.len();
                let m = l + 4;
                let old = u32::from_le_bytes(b[l..m].try_into().unwrap());
                b[m + 1] = 1;
                let mut h = vec![0x31; 32];
                h.extend_from_slice(&root.0);
                h.extend_from_slice(&code.to_le_bytes());
                b[l..m].copy_from_slice(&(old + h.len() as u32).to_le_bytes());
                b.splice(m + 176..m + 176, h);
                b
            };
        {
            let label = "physical-max-long-five";
            let events = 5u32;
            let mut state = base.clone();
            state.total_locked = 1_000_000;
            // Exactly the seven distinct retained epochs from ordinary
            // native get_tap, not invented or duplicated tap snapshots.
            {
                state.reward_configured = true;
                state.reward = tee_market_api::RewardConfig::genesis(T0 - 1000);
                state.reward.reward_adjustment = 1;
                state.reward.calc_reward_num = 1;
                // As with the existing effective-population fixtures, these
                // members are already recognized at the initial cut.
                state.levels[1] = 100;
                state.votes.boosts_codes = vec![
                    crate::vote::BoostsCode {
                        code: [0x41; 32],
                        from_epoch: 0,
                        from_time: 0,
                    },
                    crate::vote::BoostsCode {
                        code: [0x42; 32],
                        from_epoch: 0,
                        from_time: 0,
                    },
                ];
                let mut aggregate = tagged(state.to_bytes());
                let sender = k1::boosts(&shared, &k1::wallet(&shared, &[1; 32]));
                for epoch in (2000..=8000u64).step_by(1000) {
                    let mut c = Call::new(
                        avm(root),
                        Caller::Internal(avm(sender)),
                        method::ROOT_GET_TAP,
                        tee_market_api::TapInput {
                            amount: 100,
                            epoch,
                            level: 1,
                            wallet_key: [1; 32],
                            provider: [0x11; 32],
                            code: [0x41; 32],
                        }
                        .to_body(),
                        T0 - 1000 + (epoch / 100) as u32,
                    );
                    c.seq_no = epoch as u32;
                    c.value = vec![(SHELL_CURRENCY_ID, ROOT_FEE)];
                    c.balance = vec![(SHELL_CURRENCY_ID, BAL)];
                    c.mode = StateOutputMode::DataPatchList;
                    let out = testing::call::<MiningRoot>(&aggregate, c);
                    aggregate = check_ok(&aggregate, &out);
                }
                let journal = Journal::open(&aggregate).unwrap();
                state = State::from_bytes(&aggregate[..journal.start]).unwrap();
                assert_eq!((state.taps.len(), state.population.len()), (7, 7));
                assert!(state
                    .taps
                    .iter()
                    .all(|t| t.basic_reward == tee_market_api::MINING_DUR_TAP && t.taps[1] == 100));
            }
            state.votes.proposals = crate::vote::Proposals {
                next_id: 0,
                open: 0,
            }
            .to_bytes();
            let count = (common::MAX_STATE_BYTES - state.to_bytes().len() - FOOT) / RECORD - 1;
            assert!(count < CAP);
            state.votes.proposals = crate::vote::Proposals {
                next_id: count as u64,
                open: 0,
            }
            .to_bytes();
            let mut raw = state.to_bytes();
            // The real work calls above may have installed the new pending
            // coefficient role. Preserve its exact state representation.
            if !crate::provider_role(raw[0]) {
                raw[0] = crate::ROLE_PROVIDER_SHADOW;
            }
            let prefix_len = raw.len();
            // Previous accepted first admissions all have their actual
            // canonical provider deliveries pending; no holds spent twice,
            // no duplicate providers or child identities. Construct the
            // already validated persisted encoding without 14k calls.
            for n in 1..=count as u64 {
                let endpoint = alloc::format!("https://p{n}.example/v1").into_bytes();
                let hash = common::crypto::sha256(&endpoint);
                let terms = MiningVoteInit {
                    root_account: shared.root_account,
                    initial_ballot: Some(tee_market_api::InitialBallot {
                        request_id: n,
                        wallet_key: [1; 32],
                        choice: tee_market_api::CHOICE_YES,
                        amount: 1,
                    }),
                    ids: shared.ids,
                    endpoint,
                    action: ACTION_ADMIT,
                    closes_at: T0 - 1,
                };
                let t = Ticket {
                    id: n,
                    attempt: 2,
                    stage: Stage::Deploying,
                    proposal: k1::mining_vote(&root, &state.vote_code.package_id, n, &terms),
                    provider: provider_address(root, &hash),
                    quote: quote(),
                    held: 0,
                    observation: Observation { revision: 1 },
                };
                assert!(t.valid());
                raw.extend(t.encode());
            }
            raw.extend(
                Footer {
                    count,
                    last_id: count as u64,
                    held: 0,
                }
                .encode(),
            );
            assert_eq!(Journal::open_borrowed(&raw).unwrap().footer.count, count);
            {
                assert!(raw.len() + RECORD <= common::MAX_STATE_BYTES);
                assert!(raw.len() + 2 * RECORD > common::MAX_STATE_BYTES);
            }
            eprintln!(
                "{label}: prefix {prefix_len}, existing pending {count}, state {}",
                raw.len()
            );
            let endpoint = [
                b"https://ordinary-removal.example/".as_slice(),
                &vec![b'a'; 255 - 33],
            ]
            .concat();
            assert_eq!(endpoint.len(), 255);
            assert!(tee_market_api::canonical_endpoint(&endpoint));
            let hash = common::crypto::sha256(&endpoint);
            let provider = provider_address(root, &hash);
            let mut c = propose(endpoint);
            c.to = avm(root);
            c.from = Caller::Internal(avm(k1::boosts(&shared, &k1::wallet(&shared, &[1; 32]))));
            c.seq_no = 8100;
            c.fuel = tee_market_api::provider_funding::PROPOSE_RECEIVER_FUEL;
            c.value = vec![
                (NACKL_CURRENCY_ID, 1),
                (
                    SHELL_CURRENCY_ID,
                    PROPOSAL_CREATION_ATTACHMENT + tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE + 1,
                ),
            ];
            let mut a = Propose::from_body(&c.body).unwrap();
            a.action = tee_market_api::ACTION_REMOVE;
            a.request_id = count as u64 + 1;
            c.body = a.to_body();
            let out = emit(
                &alloc::format!("{label}-propose"),
                provider_read(&raw, &c, provider, hash, events),
                12,
                0,
            );
            let p = out.outbound_intents[0].clone();
            let h = out.callback_intents[0].handler_method_id;
            let after = testing::applied(&raw, &out);
            let j = Journal::open_borrowed(&after).unwrap();
            assert_eq!(j.footer.count, count + 1);
            let id = count as u64 + 1;
            assert_eq!(j.locate(id).unwrap().1.stage, Stage::Proposal);
            let mut overflow = c.clone();
            let mut a = Propose::from_body(&overflow.body).unwrap();
            a.request_id = id + 1;
            overflow.body = a.to_body();
            let rejected = emit(
                "physical-capacity-additional-proposal-denied",
                provider_read(&after, &overflow, provider, hash, events),
                12,
                status::FULL,
            );
            assert!(
                rejected.state_update.is_none()
                    && rejected.event_intents.is_empty()
                    && rejected.outbound_intents.is_empty()
                    && rejected.callback_intents.is_empty()
            );
            // A callback at the last sorted key also proves no full scan.
            let out = emit(
                &alloc::format!("{label}-proposal-ack"),
                frame(&after, common::addr(p.destination), h, 0, vec![]),
                1,
                0,
            );
            let opened = testing::applied(&after, &out);
            let j = Journal::open_borrowed(&opened).unwrap();
            assert_eq!(j.locate(id).unwrap().1.stage, Stage::Open);
            assert_eq!(&after[..prefix_len], &opened[..prefix_len]);
            let mut population_call = decision(&p, true);
            population_call.to = avm(root);
            population_call.seq_no = 9000;
            population_call.fuel = tee_market_api::provider_funding::POPULATION_RECEIVER_FUEL;
            population_call.method = method::ROOT_VOTE_POPULATION;
            population_call.value =
                vec![(SHELL_CURRENCY_ID, ROOT_FEE + tee_market_api::ROOT_REPLY)];
            let mut pop_raw = testing::raw_input(&opened, &population_call);
            let l = 260 + 2 + 20 * population_call.balance.len() + 4 + opened.len();
            let m = l + 4;
            let n = u32::from_le_bytes(pop_raw[l..m].try_into().unwrap());
            pop_raw[l..m].copy_from_slice(&(n + 8).to_le_bytes());
            pop_raw[m + 1] |= 4;
            pop_raw.splice(m + 176..m + 176, 1u64.to_le_bytes());
            let out = emit(&alloc::format!("{label}-population"), pop_raw, 6, 0);
            assert_eq!(
                tee_market_api::VotePopulation::from_body(&out.callback_result_body)
                    .unwrap()
                    .locked,
                state.total_locked
            );
            assert_eq!(testing::applied(&opened, &out), opened);
            let mut c = decision(&p, true);
            c.to = avm(root);
            c.seq_no = 9000;
            c.fuel = tee_market_api::provider_funding::DECISION_RECEIVER_FUEL;
            let out = emit(
                &alloc::format!("{label}-decided"),
                provider_read(&opened, &c, provider, hash, events),
                36,
                0,
            );
            let pending = testing::applied(&opened, &out);
            let j = Journal::open_borrowed(&pending).unwrap();
            let t = j.locate(id).unwrap().1;
            assert_eq!(t.stage, Stage::Deploying);
            assert_eq!(j.footer.count, count + 1);
            assert_eq!(t.observation.revision, u64::from(events) + 1);
            let prefix = pending[..j.start].to_vec();
            let returned = t.quote.gross - 1;
            let fail = emit(
                "physical-capacity-provider-deficit",
                frame(
                    &pending,
                    provider,
                    t.handler(),
                    63,
                    vec![(SHELL_CURRENCY_ID, returned)],
                ),
                1,
                0,
            );
            let deficit = testing::applied(&pending, &fail);
            let dj = Journal::open_borrowed(&deficit).unwrap();
            assert_eq!(dj.footer.count, count + 1);
            assert_eq!(dj.footer.held, returned);
            let dt = dj.locate(id).unwrap().1;
            assert_eq!(dt.stage, Stage::Deficit);
            assert_eq!(dt.held, returned);
            assert_eq!(&deficit[..dj.start], &prefix);
            let out = emit(
                &alloc::format!("{label}-provider-success"),
                frame(&pending, provider, t.handler(), 0, vec![]),
                1,
                0,
            );
            let next = testing::applied(&pending, &out);
            let j = Journal::open_borrowed(&next).unwrap();
            assert_eq!(j.footer.count, count);
            assert!(j.locate(id).is_err());
            assert_eq!(&next[..j.start], &prefix);
            assert_eq!(pending.len() - next.len(), RECORD);
        }
    }
}

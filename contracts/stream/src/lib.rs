#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::crypto::{sha256, verify_strict};
use common::{
    addr, amount_of, args, event_bytes, internal_caller, now, respond, shell, Out, Result, FUEL,
    MAX_EVENT_BYTES,
};
use tee_market_api::economics;
use tee_market_api::status;
use tee_market_api::{
    cert_status, close_reason, context_preimage, event, handover_preimage, method, Address,
    Certificate, ClosedEntry, DealEndedArgs, DealOpenedArgs, Decode, Encode, EndedArgs,
    EpochTotals, FundArgs, InvoiceArgs, PaidArgs, RefusalArgs, RemainingAllocations, StreamState,
    StreamTerms, Tmu3, DEAL_BUYER, DEAL_SELLER, PAYOUT_FEE, ROLE_PUBLICATION, ROLE_STREAM, ROUTE,
    SHELL_CURRENCY_ID, WINDOW_BYTES,
};

/// AVM event ID of `tee.params.market`.
const MARKET_EVENT_CLASS: u64 = 0x0fdd_0f8e_b92c_016d;

pub struct Stream;

impl Contract for Stream {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

/// Propose the fixed receiver reserve for a same-DApp send under G6.
/// AVM determines whether the route adds a delivery fee.
fn send_local(
    out: &mut Out,
    to: Address,
    method_id: u64,
    extra: Vec<CurrencyAmount>,
    body: Vec<u8>,
) {
    out.send_with_fuel(to, method_id, extra, body, FUEL);
}

fn emit(
    out: &mut Out,
    input: &MessageInput<'_>,
    _s: &StreamState,
    name: &str,
    fields: &[(&str, EventValue)],
) -> Result<()> {
    let mut all = fields.to_vec();
    all.sort_by_key(|f| f.0);
    // The only topic is the stream itself; its parties are in its terms
    // (`tee.stream.deployed`).
    let topics = [addr(input.destination)];
    if event_bytes(name, topics.len(), &all) > MAX_EVENT_BYTES {
        return Err(status::MALFORMED);
    }
    out.event(name, &topics, &all);
    Ok(())
}

fn tell_parties<F: Fn(u8) -> Vec<u8>>(out: &mut Out, s: &StreamState, method_id: u64, body: F) {
    out.send_with_fuel(
        s.terms.buyer_wallet,
        method_id,
        Vec::new(),
        body(DEAL_BUYER),
        FUEL,
    );
    out.send_with_fuel(
        s.terms.seller.wallet,
        method_id,
        Vec::new(),
        body(DEAL_SELLER),
        FUEL,
    );
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    let mut out = Out::new();
    // K1 line 14: an external deploy has no contract as deployer, so it is
    // the unused copy that publishes the code: it keeps nothing.
    let state = match input.caller {
        Caller::External(_) => vec![ROLE_PUBLICATION],
        Caller::Internal(deployer) => {
            // K1 line 11: only the book deploys in its DApp, and the book is
            // the first contract of that DApp; the init data is the terms.
            if addr(deployer) != common::dapp_root(input) {
                return Err(status::UNAUTHORIZED);
            }
            let terms =
                StreamTerms::from_bytes(deploy.init_data()).map_err(|_| status::MALFORMED)?;
            if deploy.salt().len() != size_of::<u64>() {
                return Err(status::MALFORMED);
            }
            // Owner decision 22.11: the book takes the deploy as always
            // succeeding and keeps no deal list, so init sends it nothing.
            // The deploy carries the buyer's money and exactly the seller's
            // handover fee.  Boosts work is funded by the seller wallet from
            // its own balance when the moneyless paid message arrives.
            let balance = amount_of(input.extra, SHELL_CURRENCY_ID);
            let seller_fee = economics::deal_network_fee(terms.closing_s, terms.stream_idle_s);
            let money = balance.saturating_sub(seller_fee);
            let s = StreamState {
                terms,
                low: 1,
                window: [0; WINDOW_BYTES],
                last_activity: now(input),
                ends_at: 0,
                done: false,
                handover_sent: false,
                funded: money,
                paid: 0,
                epoch: EpochTotals {
                    epoch: tee_market_api::mining_epoch(now(input)),
                    ..EpochTotals::default()
                },
                remaining_allocations: None,
            };
            tell_parties(&mut out, &s, method::WALLET_DEAL_OPENED, |role| {
                DealOpenedArgs {
                    role,
                    model_hash: s.terms.model_hash,
                    money,
                    prices: s.terms.seller.prices,
                }
                .to_body()
            });
            emit(
                &mut out,
                input,
                &s,
                event::STREAM_FUNDED,
                &[("amount", EventValue::U128(money))],
            )?;
            let mut state = vec![ROLE_STREAM];
            s.encode(&mut state);
            state
        }
    };
    Ok(out.finish_raw(state))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.is_callback() {
        if input.state.first() != Some(&ROLE_STREAM) {
            return Err(status::MALFORMED);
        }
        let (CanonicalMessage::Internal(message), Caller::Internal(_)) =
            (input.message, input.caller)
        else {
            return Err(status::MALFORMED);
        };
        if message
            .callback
            .is_none_or(|h| h.cause_address != input.destination)
        {
            return Err(status::MALFORMED);
        }
        // Ordinary payouts and reports request no application receipt.
        let update = match input.required_state_output_mode {
            StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
        };
        return Ok(Out::new().finish_update(update));
    }
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    let (&role, rest) = input.state.split_first().ok_or(status::MALFORMED)?;
    if role != ROLE_STREAM {
        return Err(status::MALFORMED);
    }
    let mut s = StreamState::from_bytes(rest).map_err(|_| status::MALFORMED)?;
    let mut out = Out::new();
    let now = now(input);
    let me = addr(input.destination);
    // K1 line 11: the stream compares its senders with the wallets in its
    // terms, which the book proved (the seller at `sell`, the buyer as the
    // sender of `order`), and with its book, the first contract of its DApp.
    let book = common::dapp_root(input);
    let seller_wallet = s.terms.seller.wallet;
    let buyer_wallet = s.terms.buyer_wallet;
    let body = input.message.body();
    let method = input.message.method_id();
    let mut market_read = None;
    if method == method::RECEIVE {
        common::empty_json(body)?;
        if s.done && matches!(input.caller, Caller::Internal(from) if addr(from) == book) {
            // S5: only this actual B5 return is available for another allocation.
            let returned = amount_of(input.message.extra(), SHELL_CURRENCY_ID).min(balance(input));
            if s.handover_sent {
                distribute(&mut out, &s, returned, u128::MAX, 0);
            } else if let Some(bounds) = s.remaining_allocations {
                let (_, buyer, seller) =
                    distribute(&mut out, &s, returned, bounds.buyer, bounds.seller);
                s.remaining_allocations = Some(RemainingAllocations {
                    buyer: bounds.buyer - buyer,
                    seller: bounds.seller - seller,
                });
            }
        }
        // Anyone may add SHELL, e.g. so that a stream whose rent ate its
        // reserve after `ends_at` can still pay the final close and both
        // `deal_ended` notifications. It changes no deal accounting.
        emit(&mut out, input, &s, event::STREAM_TOPPED_UP, &[])?;
        let mut state = vec![ROLE_STREAM];
        s.encode(&mut state);
        return Ok(out.finish_raw(state));
    }
    // Rejected funding must preserve the state and pending epoch work.
    // M B10/G6: `rolled` is this execution's own payout so far, counted once.
    let rolled = if method != method::STREAM_FUND {
        // A terminal close still needs the Book notification after an epoch rollover.
        let keep = if method == method::STREAM_CLOSE && s.ends_at != 0 && now > s.ends_at {
            ROUTE
        } else {
            0
        };
        roll(&mut out, input, &mut s, now, keep)
    } else {
        0
    };
    let unauthorized = status::UNAUTHORIZED;
    let closed = status::CLOSED;
    let settleable = |s: &StreamState, n: u64| -> Result<()> {
        if !s.handover_sent || s.done || s.is_closed(n) || (s.ends_at != 0 && now > s.ends_at) {
            Err(closed)
        } else {
            Ok(())
        }
    };
    match method {
        method::STREAM_HANDOVER => {
            if internal_caller(input, unauthorized)? != seller_wallet {
                return Err(unauthorized);
            }
            // S9: the seller hands over, and may change its endpoint by
            // handing over again, until the deal is done or a closing deal
            // passes `ends_at`.
            if s.done || (s.ends_at != 0 && now > s.ends_at) {
                return Err(closed);
            }
            let h = common::wire::read_handover(body).ok_or(status::MALFORMED)?;
            if !verify_strict(
                &s.terms.seller.miner_pubkey,
                &sha256(&handover_preimage(&me, &h.enc, &h.ciphertext)),
                &h.miner_sig,
            ) {
                return Err(status::BAD_HANDOVER);
            }
            // Only the first handover returns the handover fee (S5).
            // Account for the native transfer committed in this operation.
            if !s.handover_sent {
                let backing = handover_return(&s);
                if backing > 0
                    && balance(input).saturating_sub(rolled) < backing.saturating_add(PAYOUT_FEE)
                {
                    return Err(status::NOT_COVERED);
                }
                s.handover_sent = true;
                if backing > 0 {
                    refund(&mut out, &s, false, backing);
                }
            }
            // S9: the canon fields only, 201 bytes and the ciphertext, so a
            // 299-byte ciphertext still fits one 500-byte event.
            out.event(
                event::STREAM_HANDOVER,
                &[me],
                &[
                    ("ciphertext", EventValue::Data(h.ciphertext)),
                    ("enc", EventValue::Data(h.enc.to_vec())),
                    ("miner_sig", EventValue::Data(h.miner_sig.to_vec())),
                ],
            );
        }
        method::STREAM_INVOICE => {
            let caller = internal_caller(input, unauthorized)?;
            let InvoiceArgs {
                registration,
                n,
                cert,
            } = args(body)?;
            let seller = &s.terms.seller;
            if caller != seller.wallet {
                return Err(unauthorized);
            }
            settleable(&s, n)?;
            if registration.miner_pubkey != seller.miner_pubkey || registration.expires_at <= now {
                return Err(status::NOT_ACTIVE);
            }
            let t = verified(&cert, &s.terms, &me, n)
                .filter(|t| cert_status::is_paid(t.status))
                .ok_or(status::BAD_CERT)?;
            let amount = economics::invoice_payout(
                &seller.prices,
                seller.context_length,
                amount_of(input.extra, SHELL_CURRENCY_ID),
                t.input_tokens.into(),
                t.cached_tokens.into(),
                t.output_tokens.into(),
            )
            .ok_or(status::BAD_CERT)?;
            // G6/S3: fund the mandatory Book report and preserve the close budget.
            let free = balance(input)
                .saturating_sub(rolled)
                .checked_sub(economics::invoice_keep() + ROUTE)
                .ok_or(status::NOT_COVERED)?
                .saturating_sub(PAYOUT_FEE);
            let amount = amount.min(free);
            let commission =
                economics::commission_for(amount, s.terms.commission_bp).min(free - amount);
            if amount > 0 {
                // S9: the seller is paid with the canonical `receive`; the
                // work goes to its Boosts through its wallet once per small
                // mining epoch (S10).
                out.receive(seller_wallet, shell(amount), FUEL);
            }
            record(&mut s, n, now);
            s.paid = s.paid.saturating_add(amount);
            let e = &mut s.epoch;
            e.input = e.input.saturating_add(t.input_tokens.into());
            e.cached = e.cached.saturating_add(t.cached_tokens.into());
            e.output = e.output.saturating_add(t.output_tokens.into());
            e.amount = e.amount.saturating_add(amount);
            e.commission = e.commission.saturating_add(commission);
            e.paid_n = e.paid_n.saturating_add(1);
            let e = entry(&t, amount);
            market_read = report(&mut out, input, &s, n, e, commission);
        }
        method::STREAM_REFUSAL => {
            let caller = internal_caller(input, unauthorized)?;
            let RefusalArgs { n, cert } = args(body)?;
            if caller != seller_wallet && caller != buyer_wallet {
                return Err(unauthorized);
            }
            settleable(&s, n)?;
            let t = verified(&cert, &s.terms, &me, n)
                .filter(|t| cert_status::is_refusal(t.status))
                .ok_or(status::BAD_CERT)?;
            record(&mut s, n, now);
            s.epoch.refused_n = s.epoch.refused_n.saturating_add(1);
            let e = entry(&t, 0);
            market_read = report(&mut out, input, &s, n, e, 0);
        }
        method::STREAM_FUND => {
            if internal_caller(input, unauthorized)? != book {
                return Err(unauthorized);
            }
            let FundArgs { payer } = args(body)?;
            let money = amount_of(input.message.extra(), SHELL_CURRENCY_ID);
            if payer != buyer_wallet || !s.handover_sent || s.done || s.ends_at != 0 {
                // S7: a refused fund goes back to the payer, less that return's route.
                let back = money.saturating_sub(ROUTE);
                if back > 0 {
                    out.receive(payer, shell(back), FUEL);
                }
                emit(
                    &mut out,
                    input,
                    &s,
                    event::STREAM_REFUNDED,
                    &[("amount", EventValue::U128(back))],
                )?;
                let mut state = vec![ROLE_STREAM];
                s.encode(&mut state);
                return Ok(out.finish_raw(state));
            }
            roll(&mut out, input, &mut s, now, 0);
            s.last_activity = now;
            s.funded = s.funded.saturating_add(money);
            emit(
                &mut out,
                input,
                &s,
                event::STREAM_FUNDED,
                &[("amount", EventValue::U128(money))],
            )?;
        }
        method::STREAM_CLOSE => {
            if s.done {
                return Err(closed);
            }
            // Design record 88: one byte, the reason; 1 (key change) lets the seller
            // start closing an active deal at any time. An address change is
            // a repeated handover (owner's decision of 24.11.2026).
            let reason: u8 = args(body)?;
            if reason > close_reason::KEY_CHANGE {
                return Err(status::MALFORMED);
            }
            let seller = matches!(input.caller, Caller::Internal(a) if addr(a) == seller_wallet);
            if reason != close_reason::NONE && !seller {
                return Err(status::UNAUTHORIZED);
            }
            let not_expired = status::NOT_EXPIRED;
            if s.ends_at != 0 && now > s.ends_at {
                final_close(&mut out, input, &mut s, book, rolled);
            } else if s.ends_at == 0 {
                let idle = now > s.last_activity.saturating_add(s.terms.stream_idle_s.into());
                let buyer = matches!(input.caller, Caller::Internal(a) if addr(a) == buyer_wallet);
                if reason == close_reason::NONE && !buyer && !idle {
                    return Err(not_expired);
                }
                s.ends_at = now.saturating_add(s.terms.closing_s.into()).max(1);
                emit(
                    &mut out,
                    input,
                    &s,
                    event::STREAM_CLOSING,
                    &[
                        ("ends_at", EventValue::U64(s.ends_at)),
                        ("reason", EventValue::U64(reason.into())),
                    ],
                )?;
            } else {
                return Err(not_expired);
            }
        }
        _ => return Err(status::MALFORMED),
    }
    let mut state = vec![ROLE_STREAM];
    s.encode(&mut state);
    let mut output = out.finish_raw(state);
    output.outbound_event_reads.extend(market_read);
    Ok(output)
}

fn record(s: &mut StreamState, n: u64, now: u64) {
    s.close(n);
    s.last_activity = now;
}

fn report(
    out: &mut Out,
    input: &MessageInput<'_>,
    s: &StreamState,
    n: u64,
    e: ClosedEntry,
    commission: u128,
) -> Option<EventReadEntry> {
    // The book owns the request result event.  The stream only carries the
    // authenticated entry and the paid-invoice commission to its book.
    let outbound_index = out.outbound.len() as u32;
    let body = tee_market_api::ClosedArgs {
        n,
        entry: e,
        seller_wallet: s.terms.seller.wallet,
        prices: s.terms.seller.prices,
        provider_id: sha256(&s.terms.seller.provider),
    }
    .to_body();
    send_local(
        out,
        common::dapp_root(input),
        method::MARKET_CLOSED,
        if commission > 0 {
            shell(commission)
        } else {
            Vec::new()
        },
        body,
    );
    market_read_at(input, outbound_index)
}

/// The wallets provide the declarations: the market parameters and, on an
/// invoice, the mining root's eligibility changes (B §5). The book checks
/// the exact source addresses and receives fresh results for this message.
fn market_read_at(input: &MessageInput<'_>, outbound_index: u32) -> Option<EventReadEntry> {
    let CanonicalMessage::Internal(message) = input.message else {
        return None;
    };
    let reads: Vec<_> = message
        .event_reads?
        .iter()
        .filter(|r| {
            r.event_class == MARKET_EVENT_CLASS
                || r.event_class == tee_market_api::BOOK_CODE_EVENT_CLASS
                || r.event_class == tee_market_api::ELIGIBILITY_EVENT_CLASS
        })
        .collect();
    (!reads.is_empty()).then_some(EventReadEntry {
        outbound_index,
        reads,
    })
}

/// A plain native payout. Its amount is counted when the output is sent.
fn refund(out: &mut Out, s: &StreamState, buyer: bool, value: u128) {
    out.receive(
        if buyer {
            s.terms.buyer_wallet
        } else {
            s.terms.seller.wallet
        },
        shell(value),
        FUEL,
    );
}

fn handover_return(s: &StreamState) -> u128 {
    s.terms.handover_backing.saturating_sub(PAYOUT_FEE)
}

/// Allocate actual usable funds in S5 order, with the route paid by each send.
fn distribute(
    out: &mut Out,
    s: &StreamState,
    mut left: u128,
    buyer_cap: u128,
    seller_cap: u128,
) -> (u128, u128, u128) {
    let buyer = left.saturating_sub(PAYOUT_FEE).min(buyer_cap);
    if buyer > 0 {
        refund(out, s, true, buyer);
        left -= buyer + PAYOUT_FEE;
    }
    let seller = if buyer == buyer_cap {
        left.saturating_sub(PAYOUT_FEE).min(seller_cap)
    } else {
        0
    };
    if seller > 0 {
        refund(out, s, false, seller);
        left -= seller + PAYOUT_FEE;
    }
    (left, buyer, seller)
}

/// `rolled` is this execution's own payout before the close (M B10/G6).
fn final_close(
    out: &mut Out,
    input: &MessageInput<'_>,
    s: &mut StreamState,
    book: Address,
    rolled: u128,
) {
    // S5: `ended` always goes, so its fixed funding (G6) is kept before the
    // work delivery, the notices and the allocations.
    let spent = rolled + ROUTE + flush(out, input, s, rolled + 3 * ROUTE);
    s.done = true;
    s.epoch = EpochTotals {
        epoch: s.epoch.epoch,
        ..EpochTotals::default()
    };
    let avail = balance(input).saturating_sub(spent);
    let notify = avail >= 2 * ROUTE;
    let left = if notify { avail - 2 * ROUTE } else { avail };
    let (left, refunded, seller) = if s.handover_sent {
        distribute(out, s, left, u128::MAX, 0)
    } else {
        distribute(out, s, left, s.terms.deal_money, handover_return(s))
    };
    if !s.handover_sent {
        s.remaining_allocations = Some(RemainingAllocations {
            buyer: s.terms.deal_money - refunded,
            seller: s.terms.handover_backing - seller,
        });
    }
    send_ended(out, s, book, shell(left));
    if notify {
        tell_parties(out, s, method::WALLET_DEAL_ENDED, |role| {
            DealEndedArgs {
                role,
                model_hash: s.terms.model_hash,
                refunded,
                paid_total: s.paid,
                opened: true,
            }
            .to_body()
        });
    }
}

fn send_ended(out: &mut Out, s: &StreamState, book: Address, money: Vec<CurrencyAmount>) {
    send_local(
        out,
        book,
        method::MARKET_ENDED,
        money,
        EndedArgs {
            handover: s.handover_sent,
            seller_wallet: s.terms.seller.wallet,
        }
        .to_body(),
    );
}

/// The stream's native SHELL balance.
fn balance(input: &MessageInput<'_>) -> u128 {
    amount_of(input.extra, SHELL_CURRENCY_ID)
}

/// Before any call of a later small mining epoch, deliver the previous epoch's
/// work while preserving the funding needed by this call. Returns the fixed
/// funding of the delivery it sends, else 0.
fn roll(
    out: &mut Out,
    input: &MessageInput<'_>,
    s: &mut StreamState,
    now: u64,
    keep: u128,
) -> u128 {
    let epoch = tee_market_api::mining_epoch(now);
    if s.epoch.epoch == epoch {
        return 0;
    }
    let sent = flush(out, input, s, keep);
    s.epoch = EpochTotals {
        epoch,
        ..EpochTotals::default()
    };
    sent
}

/// Sends the epoch's paid work to the seller's wallet, which pays its Boosts'
/// rent and funds its onward messages from its own balance (owner decision
/// of 24.11.2026). An epoch without a paid amount or without enough balance
/// for the stream's own cross-DApp route is not sent. The delivery carries
/// no SHELL and still keeps `keep`, which includes this execution's earlier
/// payouts, for the call's remaining messages. Returns the delivery's fixed
/// funding `ROUTE` when sent, else 0.
fn flush(out: &mut Out, input: &MessageInput<'_>, s: &StreamState, keep: u128) -> u128 {
    if s.epoch.paid_n == 0 || s.epoch.amount == 0 {
        return 0;
    }
    if balance(input) < keep.saturating_add(ROUTE) {
        return 0;
    }
    out.send_with_fuel(
        s.terms.seller.wallet,
        method::WALLET_PAID,
        Vec::new(),
        PaidArgs {
            model_hash: s.terms.model_hash,
            totals: s.epoch,
            provider_id: sha256(&s.terms.seller.provider),
        }
        .to_body(),
        FUEL,
    );
    ROUTE
}

fn entry(t: &Tmu3, amount: u128) -> ClosedEntry {
    ClosedEntry {
        status: t.status,
        code: t.code,
        input: t.input_tokens.into(),
        cached: t.cached_tokens.into(),
        output: t.output_tokens.into(),
        first_token_ms: t.first_token_ms,
        generation_ms: t.generation_ms,
        amount,
    }
}

fn verified(cert: &Certificate, terms: &StreamTerms, me: &Address, n: u64) -> Option<Tmu3> {
    let t = cert.fields()?;
    if t.miner_pubkey != terms.seller.miner_pubkey
        || t.model_hash != terms.model_hash
        || t.cached_tokens > t.input_tokens
        || t.context != sha256(&context_preimage(me, n))
    {
        return None;
    }
    verify_strict(&t.miner_pubkey, &sha256(cert.preimage()), &cert.signature()).then_some(t)
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(Stream, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fuzz;

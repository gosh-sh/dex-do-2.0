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
    cert_status, context_preimage, event, handover_preimage, method, Address, Certificate,
    ClosedArgs, DealEndedArgs, DealOpenedArgs, Decode, Encode, EndedArgs, EpochTotals, FundArgs,
    InvoiceArgs, InvoiceList, InvoiceRow, PaidArgs, RefusalArgs, RemainingAllocations,
    StreamInvoice, StreamTerms, Tmu5, DEAL_BUYER, DEAL_SELLER, PAYOUT_FEE, ROLE_PUBLICATION,
    ROLE_STREAM, ROUTE, SHELL_CURRENCY_ID, WINDOW_BYTES,
};

/// Fresh-market seller liveness timeout (Design record 342).
const SELLER_TIMEOUT_S: u64 = 1200;

/// AVM event ID of `tee.params.market`.
const MARKET_EVENT_CLASS: u64 = 0x0fdd_0f8e_b92c_016d;

use tee_market_api::StreamState;
mod fund_state;
mod minute_state;
use minute_state::MinuteState;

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
    fuel: u128,
) {
    out.send_with_fuel(to, method_id, extra, body, fuel);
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
    let fuel = if method_id == method::WALLET_DEAL_OPENED {
        tee_market_api::economics::wallet_opened_fuel(&s.terms.seller.rates)
    } else {
        FUEL
    };
    out.send_with_fuel(
        s.terms.buyer_wallet,
        method_id,
        Vec::new(),
        body(DEAL_BUYER),
        fuel,
    );
    out.send_with_fuel(
        s.terms.seller.wallet,
        method_id,
        Vec::new(),
        body(DEAL_SELLER),
        fuel,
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
            // Only ordinary internal deployments carry the message-body
            // bound; an external publication also carries inline code.
            if input.message.body().len() > tee_market_api::MAX_MESSAGE_BODY {
                return Err(status::MALFORMED);
            }
            // K1 line 11: only the book deploys in its DApp, and the book is
            // the first contract of that DApp; the init data is the terms.
            if addr(deployer) != common::dapp_root(input) {
                return Err(status::UNAUTHORIZED);
            }
            let terms =
                StreamTerms::from_bytes(deploy.init_data()).map_err(|_| status::MALFORMED)?;
            if deploy.salt().len() != size_of::<u64>()
                || sha256(terms.model_name.as_bytes()) != terms.model_hash
                || terms.seller.rates.method() != Some(terms.flags)
            {
                return Err(status::MALFORMED);
            }
            // Owner decision 22.11: the book takes the deploy as always
            // succeeding and keeps no deal list, so init sends it nothing.
            // The deploy carries the buyer's money and exactly the seller's
            // handover fee.  Boosts work is funded by the seller wallet from
            // its own balance when the moneyless paid message arrives.
            let balance = amount_of(input.extra, SHELL_CURRENCY_ID);
            // The frozen slot backing can exceed the current minimum fee.
            // Its excess is not buyer money and remains the seller's backing.
            let money = balance.saturating_sub(terms.handover_backing);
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
                    model_name: s.terms.model_name,
                    flags: s.terms.flags,
                    money,
                    rates: s.terms.seller.rates.clone(),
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
            MinuteState::fresh().encode(&s)
        }
    };
    Ok(out.finish_raw(state))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.body().len() > tee_market_api::MAX_MESSAGE_BODY {
        return Err(status::MALFORMED);
    }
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
    if input.message.method_id() == method::STREAM_FUND {
        return fund_state::process(input);
    }
    let (mut s, mut minutes) = MinuteState::decode(rest)?;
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
        // reserve after seller silence can still pay the final close and both
        // `deal_ended` notifications. It changes no deal accounting.
        emit(&mut out, input, &s, event::STREAM_TOPPED_UP, &[])?;
        return Ok(out.finish_raw(minutes.encode(&s)));
    }
    // Rejected funding must preserve the state and pending epoch work.
    // M B10/G6: `rolled` is this execution's own payout so far, counted once.
    let rolled = if !matches!(
        method,
        method::STREAM_FUND
            | method::STREAM_INVOICE
            | method::STREAM_REFUSAL
            | method::STREAM_CLOSE
    ) {
        roll(&mut out, input, &mut s, &mut minutes, now, 0)?
    } else {
        0
    };
    let unauthorized = status::UNAUTHORIZED;
    let closed = status::CLOSED;
    let settleable = |s: &StreamState, n: u64| -> Result<()> {
        if !s.handover_sent || s.done || s.is_closed(n) {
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
            // S9: the seller can hand over or change the endpoint until done.
            if s.done {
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
            s.last_activity = now;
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
            let StreamInvoice {
                invoice:
                    InvoiceArgs {
                        registration,
                        list,
                        signature,
                    },
                last,
            } = args(body)?;
            if caller != seller_wallet {
                return Err(unauthorized);
            }
            if !s.handover_sent || s.done {
                return Err(closed);
            }
            let seller = &s.terms.seller;
            if registration.miner_pubkey != seller.miner_pubkey || registration.expires_at <= now {
                return Err(status::NOT_ACTIVE);
            }
            let digest = sha256(&tee_market_api::stream_invoice_preimage(
                &me,
                &s.terms.model_hash,
                &list,
                last,
            ));
            if !verify_strict(&seller.miner_pubkey, &digest, &signature) {
                return Err(status::BAD_CERT);
            }
            // Publish the accepted seller liveness time without making a
            // payment, work report or reward for the empty list. A final
            // empty list also ends the deal under the existing S5 rules.
            if list.rows.is_empty() {
                if amount_of(input.message.extra(), SHELL_CURRENCY_ID) != 0 {
                    return Err(status::NOT_COVERED);
                }
                s.last_activity = now;
                emit(
                    &mut out,
                    input,
                    &s,
                    event::STREAM_EMPTY_INVOICE,
                    &[("last_activity", EventValue::U64(now))],
                )?;
                if last {
                    final_close(&mut out, input, &mut s, &mut minutes, book, 0)?;
                }
                return Ok(out.finish_raw(minutes.encode(&s)));
            }
            if !list.report_fits(&seller.rates) {
                return Err(status::MALFORMED);
            }
            // Rates are immutable deal terms. Validate the entire list once,
            // not once per row; the maximum legal invoice may carry thousands
            // of tiers beside a thousand short rows.
            let rates = seller.rates.prepare().ok_or(status::BAD_CERT)?;
            let charges: Vec<(u128, tee_market_api::TokenTotals)> = list
                .rows
                .iter()
                .map(|row| {
                    let due = rates.due(row).ok_or(status::BAD_CERT)?;
                    let tokens = rates.token_totals(row).ok_or(status::BAD_CERT)?;
                    Ok((due, tokens))
                })
                .collect::<Result<Vec<_>>>()?;
            let total_due = charges
                .iter()
                .try_fold(0u128, |sum, (due, _)| sum.checked_add(*due))
                .ok_or(status::MALFORMED)?;
            // Stage all numbers in one window and reject if any row is used,
            // stale or displaced by another row of this invoice.
            for row in &list.rows {
                settleable(&s, row.n)?;
                s.close(row.n);
            }
            if list.rows.iter().any(|row| !s.in_window(row.n)) {
                return Err(closed);
            }
            let report_fuel = economics::book_report_fuel_with_coverage(
                &s.terms.seller.rates,
                &list,
                s.terms.covered.is_some(),
            );
            // G8/S3/S4: the existing deal balance funds this report before
            // seller payment and commission. Invoice/refusal carries no SHELL.
            let report_route = report_funding(input, report_fuel)?;
            let rolled = roll_invoice(&mut out, input, &mut s, &mut minutes, now, report_route)?;
            let free = balance(input)
                .checked_sub(rolled + economics::invoice_keep() + report_route)
                .ok_or(status::NOT_COVERED)?;
            let amount = total_due.min(free.saturating_sub(PAYOUT_FEE));
            let mut pay_left = amount;
            let mut commission_left = if amount > 0 {
                free - amount - PAYOUT_FEE
            } else {
                free
            };
            let mut commission = 0u128;
            let epoch_before = s.epoch;
            for (row, (due, tokens)) in list.rows.iter().zip(charges) {
                let pay = pay_left.min(due);
                pay_left -= pay;
                let fee =
                    economics::commission_for(pay, s.terms.commission_bp).min(commission_left);
                commission_left -= fee;
                commission = commission.checked_add(fee).ok_or(status::MALFORMED)?;
                count_row(&mut s.epoch, row, tokens, pay, fee)?;
            }
            // One checked delta of every existing paid/refused counter per
            // accepted invoice. Native acceptance time, never signed service
            // timestamps or nominal requested prices.
            minutes.record(now, &epoch_before, &s.epoch)?;
            s.last_activity = now;
            s.paid = s.paid.checked_add(amount).ok_or(status::MALFORMED)?;
            if amount > 0 {
                out.receive(seller_wallet, shell(amount), FUEL);
            }
            market_read = report(&mut out, input, &s, list, amount, commission, report_fuel)?;
            if last {
                // Account once for the invoice's actual value and its own
                // outgoing reserves before distributing the rest.
                let spent = rolled
                    + report_route
                    + commission
                    + amount
                    + if amount > 0 { PAYOUT_FEE } else { 0 };
                final_close(&mut out, input, &mut s, &mut minutes, book, spent)?;
            }
        }
        method::STREAM_REFUSAL => {
            let caller = internal_caller(input, unauthorized)?;
            let RefusalArgs { n, cert } = args(body)?;
            if caller != buyer_wallet {
                return Err(unauthorized);
            }
            settleable(&s, n)?;
            let t = verified(&cert, &s.terms, &me, n)
                .filter(|t| cert_status::is_refusal(t.status))
                .ok_or(status::BAD_CERT)?;
            let row = InvoiceRow::from_tmu5(n, &t);
            let list = InvoiceList {
                rows: vec![row.clone()],
            };
            let report_fuel = economics::book_report_fuel_with_coverage(
                &s.terms.seller.rates,
                &list,
                s.terms.covered.is_some(),
            );
            // G8/S3/S4: the existing deal balance funds this report before
            // seller payment and commission. Invoice/refusal carries no SHELL.
            let report_route = report_funding(input, report_fuel)?;
            roll_invoice(&mut out, input, &mut s, &mut minutes, now, report_route)?;
            s.close(n);
            let epoch_before = s.epoch;
            count_row(
                &mut s.epoch,
                &row,
                tee_market_api::TokenTotals::default(),
                0,
                0,
            )?;
            minutes.record(now, &epoch_before, &s.epoch)?;
            market_read = report(&mut out, input, &s, list, 0, 0, report_fuel)?;
        }
        method::STREAM_CLOSE => {
            if s.done {
                return Err(closed);
            }
            // #342: buyer requests closure; anyone may finalize only after
            // strict seller silence. The close payload is empty.
            common::empty_body(body)?;
            let buyer = matches!(input.caller, Caller::Internal(a) if addr(a) == buyer_wallet);
            if now > s.last_activity.saturating_add(SELLER_TIMEOUT_S) {
                // The close caller can attach only the missing native value;
                // the host's usable balance already includes that attachment.
                // Keep accumulated paid work until its required send fits.
                let ended = economics::stream_close_notice_routes();
                let paid_route = if has_paid_work(&s) { ROUTE } else { 0 };
                if balance(input) < ended + paid_route {
                    return Err(status::NOT_COVERED);
                }
                // Preserve the existing rollover state/epoch and ordering,
                // but only after its complete terminal obligation is funded.
                let rolled = roll(&mut out, input, &mut s, &mut minutes, now, ended)?;
                final_close(&mut out, input, &mut s, &mut minutes, book, rolled)?;
            } else if buyer && s.ends_at == 0 {
                // A request in a later epoch sends previously paid work once.
                // Insufficient native coverage must not discard those totals
                // or commit a successful close request. No work, no report.
                if has_paid_work(&s)
                    && s.epoch.epoch != tee_market_api::mining_epoch(now)
                    && balance(input) < ROUTE
                {
                    return Err(status::NOT_COVERED);
                }
                roll(&mut out, input, &mut s, &mut minutes, now, 0)?;
                // The old timestamp slot is now only the close-request time,
                // not a deadline. Keep the existing wire/state shape.
                s.ends_at = now.max(1);
                emit(
                    &mut out,
                    input,
                    &s,
                    event::STREAM_CLOSING,
                    &[("requested_at", EventValue::U64(s.ends_at))],
                )?;
            } else {
                return Err(status::NOT_EXPIRED);
            }
        }
        _ => return Err(status::MALFORMED),
    }
    let mut output = out.finish_raw(minutes.encode(&s));
    output.outbound_event_reads.extend(market_read);
    Ok(output)
}

fn report(
    out: &mut Out,
    input: &MessageInput<'_>,
    s: &StreamState,
    list: InvoiceList,
    amount: u128,
    commission: u128,
    report_fuel: u128,
) -> Result<Option<EventReadEntry>> {
    // The Book receives the exact signed rows and actual allocated sums.
    let outbound_index = out.outbound.len() as u32;
    let report_hash = sha256(
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?,
    );
    if !list.report_fits(&s.terms.seller.rates) {
        return Err(status::MALFORMED);
    }
    let provider_id = sha256(&s.terms.seller.provider);
    let body = ClosedArgs {
        report_hash,
        amount,
        commission_bp: s.terms.commission_bp,
        list,
        seller_wallet: s.terms.seller.wallet,
        rates: s.terms.seller.rates.clone(),
        provider_id,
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
        report_fuel,
    );
    Ok(market_read_at(input, outbound_index, provider_id))
}

fn count_row(
    e: &mut EpochTotals,
    row: &InvoiceRow,
    totals: tee_market_api::TokenTotals,
    pay: u128,
    fee: u128,
) -> Result<()> {
    if cert_status::is_paid(row.status) {
        e.input = e.input.checked_add(totals.input).ok_or(status::MALFORMED)?;
        e.cached = e
            .cached
            .checked_add(totals.cached)
            .ok_or(status::MALFORMED)?;
        e.output = e
            .output
            .checked_add(totals.output)
            .ok_or(status::MALFORMED)?;
        e.amount = e.amount.checked_add(pay).ok_or(status::MALFORMED)?;
        e.commission = e.commission.checked_add(fee).ok_or(status::MALFORMED)?;
        e.paid_n = e.paid_n.checked_add(1).ok_or(status::MALFORMED)?;
    } else {
        e.refused_n = e.refused_n.checked_add(1).ok_or(status::MALFORMED)?;
    }
    Ok(())
}

/// The wallets provide the declarations: the market parameters and, on an
/// invoice, the mining root's eligibility changes (B §5). The book checks
/// the exact source addresses and receives fresh results for this message.
fn market_read_at(
    input: &MessageInput<'_>,
    outbound_index: u32,
    _provider: [u8; 32],
) -> Option<EventReadEntry> {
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
    #[cfg(feature = "provider-eligibility-prototype")]
    let reads = {
        use tee_market_api::{
            provider_admission, provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        };
        // The existing Wallet declaration is merely a Root-address hint;
        // Book authenticates the full derived authority against its own
        // immutable Shared identity. No Stream-side provider state or
        // extra message. The old global eligibility ring is not forwarded.
        let root_hint = reads
            .iter()
            .find(|r| r.event_class == tee_market_api::ELIGIBILITY_EVENT_CLASS)
            .map(|r| common::addr(r.source));
        let mut targeted = reads;
        targeted.retain(|r| r.event_class != tee_market_api::ELIGIBILITY_EVENT_CLASS);
        if let Some(root) = root_hint {
            let authority = tee_market_api::k1::provider_eligibility(
                &root,
                &PROVIDER_ELIGIBILITY_PACKAGE,
                &_provider,
            );
            targeted.push(avm_contract_sdk::InternalEventReadRequest {
                source: common::avm(authority),
                event_class: provider_admission::EVENT_CLASS,
            });
        }
        targeted.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        targeted.dedup_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        targeted
    };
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
    minutes: &mut MinuteState,
    book: Address,
    rolled: u128,
) -> Result<()> {
    // S5: keep all three mandatory terminal notice routes (G6) before
    // paid work delivery and allocations.
    let ended = economics::stream_close_notice_routes();
    // A terminal operation cannot clear paid work unless its outbound report
    // and mandatory end notices are funded. Existing usable deal balance is
    // used first; a close caller may attach the shortfall (not a new price).
    let keep = rolled.checked_add(ended).ok_or(status::MALFORMED)?;
    let paid_route = if has_paid_work(s) { ROUTE } else { 0 };
    let required = keep.checked_add(paid_route).ok_or(status::MALFORMED)?;
    if balance(input) < required {
        return Err(status::NOT_COVERED);
    }
    let spent = keep + flush(out, input, s, minutes, keep)?;
    s.done = true;
    s.epoch = EpochTotals {
        epoch: s.epoch.epoch,
        ..EpochTotals::default()
    };
    minutes.reset();
    let left = balance(input).saturating_sub(spent);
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
    tell_parties(out, s, method::WALLET_DEAL_ENDED, |role| {
        DealEndedArgs {
            role,
            model_hash: s.terms.model_hash,
            model_name: s.terms.model_name,
            flags: s.terms.flags,
            refunded,
            paid_total: s.paid,
            opened: true,
        }
        .to_body()
    });
    Ok(())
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
        tee_market_api::BOOK_ENDED_FUEL,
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
    minutes: &mut MinuteState,
    now: u64,
    keep: u128,
) -> Result<u128> {
    let epoch = tee_market_api::mining_epoch(now);
    if s.epoch.epoch == epoch {
        return Ok(0);
    }
    let sent = flush(out, input, s, minutes, keep)?;
    s.epoch = EpochTotals {
        epoch,
        ..EpochTotals::default()
    };
    minutes.reset();
    Ok(sent)
}

/// The deal funds its own Book report. An invoice/refusal is never a top-up;
/// keep incoming value out of settlement, and preflight the route against the
/// authenticated usable deal balance before any row is committed.
fn report_funding(input: &MessageInput<'_>, fuel: u128) -> Result<u128> {
    let required = if fuel == 0 {
        0
    } else {
        fuel + tee_market_api::DELIVERY_FEE
    };
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) != 0 {
        return Err(status::NOT_COVERED);
    }
    Ok(required)
}

/// S3/S4: roll exactly once and keep the mandatory report and close funded.
fn roll_invoice(
    out: &mut Out,
    input: &MessageInput<'_>,
    s: &mut StreamState,
    minutes: &mut MinuteState,
    now: u64,
    report_route: u128,
) -> Result<u128> {
    let keep = economics::invoice_keep() + report_route;
    let due = s.epoch.epoch != tee_market_api::mining_epoch(now) && has_paid_work(s);
    if balance(input) < keep + if due { ROUTE } else { 0 } {
        return Err(status::NOT_COVERED);
    }
    roll(out, input, s, minutes, now, keep)
}

fn has_paid_work(s: &StreamState) -> bool {
    s.epoch.paid_n != 0 && s.epoch.amount != 0
}

/// Sends the epoch's paid work to the seller's wallet, which pays its Boosts'
/// rent and funds its onward messages from its own balance (owner decision
/// of 24.11.2026). An epoch without a paid amount or without enough balance
/// for the stream's own cross-DApp route is not sent. The delivery carries
/// no SHELL and still keeps `keep`, which includes this execution's earlier
/// payouts, for the call's remaining messages. Returns the delivery's fixed
/// funding `ROUTE` when sent, else 0.
fn flush(
    out: &mut Out,
    input: &MessageInput<'_>,
    s: &StreamState,
    minutes: &MinuteState,
    keep: u128,
) -> Result<u128> {
    if !has_paid_work(s) {
        return Ok(0);
    }
    if balance(input) < keep.saturating_add(ROUTE) {
        return Ok(0);
    }
    out.send_with_fuel(
        s.terms.seller.wallet,
        method::WALLET_PAID,
        Vec::new(),
        minutes.paid_body(
            PaidArgs {
                model_hash: s.terms.model_hash,
                model_name: s.terms.model_name,
                flags: s.terms.flags,
                totals: s.epoch,
                provider_id: sha256(&s.terms.seller.provider),
            },
            now(input),
        )?,
        FUEL,
    );
    Ok(ROUTE)
}

fn verified(cert: &Certificate, terms: &StreamTerms, me: &Address, n: u64) -> Option<Tmu5> {
    let t = cert.fields()?;
    if t.miner_pubkey != terms.seller.miner_pubkey
        || t.model_hash != terms.model_hash
        || !InvoiceRow::from_tmu5(n, &t).valid_for(&terms.seller.rates)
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

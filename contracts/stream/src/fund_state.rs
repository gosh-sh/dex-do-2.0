//! Ordinary top-up only: the pricing table is immutable after a validated
//! Init. Preserve its exact bytes, without allocating or validating all tiers
//! again on a money-only operation. No price calculation is performed here.
use super::*;
use tee_market_api::{CoveredTerms, Hash, ModelName, Protected, RateKey, Rates, Reader};

struct FundState<'a> {
    model_hash: Hash,
    model_name: ModelName,
    buyer: Address,
    seller: Address,
    rates: &'a [u8],
    provider: &'a [u8],
    ends_at: u64,
    done: bool,
    handover: bool,
    funded: u128,
    funded_at: usize,
    epoch: EpochTotals,
    epoch_at: usize,
    minutes: MinuteState,
    minute_at: usize,
}

fn bad<T>(v: core::result::Result<T, tee_market_api::DecodeError>) -> Result<T> {
    v.map_err(|_| status::MALFORMED)
}

impl<'a> FundState<'a> {
    fn open(raw: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        if bad(r.get::<u8>())? != ROLE_STREAM {
            return Err(status::MALFORMED);
        }
        let model_hash = bad(r.get())?;
        let model_name = bad(r.get())?;
        let buyer = bad(r.get())?;
        bad(r.bytes(64))?; // buyer key and box key
        let seller = bad(r.get())?;
        bad(r.bytes(64))?; // seller miner key and TLS hash
        bad(r.bytes(32))?; // immutable rate text digest
        let count = u16::from_be_bytes(bad(r.array())?) as usize;
        if count == 0 || count > Rates::MAX_LINES {
            return Err(status::MALFORMED);
        }
        let rates = bad(r.bytes(count * Rates::LINE_LEN))?;
        let n = usize::from(bad(r.get::<u8>())?);
        let provider = bad(r.bytes(n))?;
        if !tee_market_api::canonical_endpoint(provider) {
            return Err(status::MALFORMED);
        }
        let _: u32 = bad(r.get())?; // frozen commission
        let deal_money: u128 = bad(r.get())?;
        let handover_backing: u128 = bad(r.get())?;
        let _: u64 = bad(r.get())?; // last_activity
        let ends_at = bad(r.get())?;
        let done: bool = bad(r.get())?;
        let handover = bad(r.get())?;
        let funded_at = r.position();
        let funded = bad(r.get())?;
        let _: u128 = bad(r.get())?; // paid
        let epoch_at = r.position();
        let epoch = bad(r.get())?;
        let _: u64 = bad(r.get())?; // low replay number
        bad(r.bytes(WINDOW_BYTES))?;
        let extension_at = r.position();
        let tail = bad(r.bytes(r.remaining()))?;
        // A valid state extension is shorter than MINS; therefore an exact
        // suffix after the fixed fields cannot be confused with its fields.
        let minute_len = MinuteState::fund_suffix_len(tail);
        let minute_at = raw.len() - minute_len;
        let mut extension = Reader::new(&raw[extension_at..minute_at]);
        let mask = if extension.is_empty() {
            0
        } else {
            let version: u8 = bad(extension.get())?;
            let mask: u8 = bad(extension.get())?;
            if version != 1 || mask == 0 || mask & !11 != 0 {
                return Err(status::MALFORMED);
            }
            mask
        };
        if mask & 1 != 0 {
            let _: Protected = bad(extension.get())?;
        }
        if mask & 2 != 0 {
            let _: CoveredTerms = bad(extension.get())?;
        }
        if mask & 8 != 0 {
            let bounds: RemainingAllocations = bad(extension.get())?;
            if !done || handover || bounds.buyer > deal_money || bounds.seller > handover_backing {
                return Err(status::MALFORMED);
            }
        }
        if !extension.is_empty() {
            return Err(status::MALFORMED);
        }
        let minutes = MinuteState::from_fund_suffix(&raw[minute_at..], &epoch)?;
        Ok(Self {
            model_hash,
            model_name,
            buyer,
            seller,
            rates,
            provider,
            ends_at,
            done,
            handover,
            funded,
            funded_at,
            epoch,
            epoch_at,
            minutes,
            minute_at,
        })
    }

    /// The paid packet needs only the already validated frozen pricing method,
    /// not a decoded price schedule. Single allocation-free pass when an old
    /// paid epoch actually sends; otherwise even this work is unnecessary.
    fn pricing_method(&self) -> Result<u64> {
        let (mut all_in, mut all_out, mut paid_in, mut paid_out) = (0u8, 0u8, 0u8, 0u8);
        let mut paid = false;
        let mut lines = self.rates.as_chunks::<15>().0;
        // Init proved ordering by (kind,size,variant,tier). The pricing
        // method depends only on kind and whether any tier is nonzero.
        // Jump to the next kind, and stop scanning its prices on first paid
        // tier. No per-tier key validation or allocation on frozen input.
        while let Some(first) = lines.first() {
            let kind = first[0];
            let count = lines.partition_point(|line| line[0] == kind);
            let key = RateKey {
                kind,
                size: first[1],
                variant: first[2],
            };
            if !key.valid() {
                return Err(status::MALFORMED);
            }
            let value = lines[..count].iter().any(|line| line[7..15] != [0; 8]);
            paid |= value;
            let bit = 1u8 << key.unit();
            if key.is_result() {
                all_out |= bit;
                if value {
                    paid_out |= bit;
                }
            } else if key.is_input() {
                all_in |= bit;
                if value {
                    paid_in |= bit;
                }
            }
            lines = &lines[count..];
        }
        let (i, o) = if paid {
            (paid_in, paid_out)
        } else {
            (all_in, all_out)
        };
        if paid && o.count_ones() > 1 {
            return Err(status::MALFORMED);
        }
        Ok(if o != 0 {
            o.trailing_zeros().into()
        } else if i != 0 {
            i.trailing_zeros().into()
        } else {
            7
        })
    }
}

fn finish(input: &MessageInput<'_>, out: Out, patches: Vec<StatePatch>) -> Result<MessageOutput> {
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(patches),
        StateOutputMode::FullReplace => {
            let mut raw = input.state.to_vec();
            for p in patches {
                let a = p.offset as usize;
                let b = a + p.old_len as usize;
                raw.get_mut(a..b)
                    .ok_or(status::MALFORMED)?
                    .copy_from_slice(&p.new_bytes);
            }
            StateUpdate::FullReplace(raw)
        }
    };
    Ok(out.finish_update(update))
}

fn patch(at: usize, bytes: Vec<u8>) -> StatePatch {
    StatePatch {
        offset: at as u32,
        old_len: bytes.len() as u32,
        new_bytes: bytes,
    }
}

pub(super) fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    let mut state = FundState::open(input.state)?;
    if internal_caller(input, status::UNAUTHORIZED)? != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    let FundArgs { payer } = args(input.message.body())?;
    let money = amount_of(input.message.extra(), SHELL_CURRENCY_ID)
        .checked_sub(tee_market_api::STREAM_FUND_RETURN_FUNDING)
        .ok_or(status::NOT_COVERED)?;
    let mut out = Out::new();
    let topic = [addr(input.destination)];
    if payer != state.buyer || !state.handover || state.done || state.ends_at != 0 {
        if money > 0 {
            if balance(input) < money.saturating_add(PAYOUT_FEE) {
                return Err(status::NOT_COVERED);
            }
            out.receive(payer, shell(money), FUEL);
        }
        out.event(
            event::STREAM_REFUNDED,
            &topic,
            &[("amount", EventValue::U128(money))],
        );
        return finish(input, out, Vec::new());
    }
    let now = now(input);
    let epoch = tee_market_api::mining_epoch(now);
    let mut patches = vec![patch(
        state.funded_at,
        state.funded.saturating_add(money).to_bytes(),
    )];
    if state.epoch.epoch != epoch {
        // Preserve the existing non-close S10 rollover policy and exact packet.
        if state.epoch.paid_n != 0 && state.epoch.amount != 0 && balance(input) >= ROUTE {
            let flags = state.pricing_method()?;
            let body = state.minutes.paid_body(
                PaidArgs {
                    model_hash: state.model_hash,
                    model_name: state.model_name,
                    flags,
                    totals: state.epoch,
                    provider_id: sha256(state.provider),
                },
                now,
            )?;
            out.send_with_fuel(state.seller, method::WALLET_PAID, Vec::new(), body, FUEL);
        }
        let empty = EpochTotals {
            epoch,
            ..EpochTotals::default()
        };
        patches.push(patch(state.epoch_at, empty.to_bytes()));
        state.minutes.reset();
        let minutes = state.minutes.fund_suffix();
        if !minutes.is_empty() {
            patches.push(patch(state.minute_at, minutes));
        }
    }
    out.event(
        event::STREAM_FUNDED,
        &topic,
        &[("amount", EventValue::U128(money))],
    );
    finish(input, out, patches)
}

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::json::{self, Value};
use common::{addr, event_bytes, internal_caller, respond, Out, Result, MAX_EVENT_BYTES};
use tee_market_api::status;
use tee_market_api::{event, method, Encode, MarketValues, Reader, Shared, ROLE_PARAMETERS};

pub const START_TUNING: &[u8] = br#"{"pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5},"recovery_share_percent":5,"deal_ahead":10,"rank_window_s":1800}"#;
pub const START_MARKET: &[u8] =
    br#"{"offer_lifetime_s":300,"closing_s":1200,"stream_idle_s":3600,"book_keep":0,"top_up":0,"commission_bp":50,"referral_bp":0}"#;

const MALFORMED: u32 = status::MALFORMED;
/// AVM event ID of `tee.params.market`.
const MARKET_EVENT_CLASS: u64 = 0x0fdd_0f8e_b92c_016d;
/// AVM event ID of `tee.params.book_code` (N4).
const BOOK_CODE_EVENT_CLASS: u64 = 0xe64c_3f58_432e_d90e;
/// The state layout: tuning and market only (N1, N2).
const STATE_VERSION: u8 = 3;

pub struct Parameters;

impl Contract for Parameters {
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
    // K1: init `ids`, owner `gosh`; an external deploy is the unused copy.
    let shared =
        common::k1::shared(deploy.init_data(), deploy.owner_id()).ok_or(status::MALFORMED)?;
    common::deployed_by_dapp_root(input)?;
    let tuning = json::parse(START_TUNING).ok_or(status::MALFORMED)?;
    tuning_ok(&tuning).ok_or(status::MALFORMED)?;
    let market = json::parse(START_MARKET)
        .and_then(|m| market_values(&m))
        .ok_or(status::MALFORMED)?;
    let me = addr(input.destination);
    let mut out = Out::new();
    out.event(
        event::PARAMS_TUNING,
        &[me],
        &[("tuning", EventValue::Data(START_TUNING.to_vec()))],
    );
    publish_market(&mut out, me, START_MARKET)?;
    let state = Config {
        shared,
        tuning: START_TUNING.to_vec(),
        market_json: START_MARKET.to_vec(),
        market,
    };
    Ok(out.finish_raw(state.to_bytes()))
}

/// What the parameters contract stores: tuning and market (N2).
struct Config {
    shared: Shared,
    tuning: Vec<u8>,
    market_json: Vec<u8>,
    market: MarketValues,
}

impl Config {
    fn to_bytes(&self) -> Vec<u8> {
        let mut s = vec![ROLE_PARAMETERS, STATE_VERSION];
        self.shared.encode(&mut s);
        self.tuning.encode(&mut s);
        self.market_json.encode(&mut s);
        self.market.encode(&mut s);
        s
    }
}

fn read(raw: &[u8]) -> Result<Config> {
    let bad = |_| MALFORMED;
    let mut r = Reader::new(raw);
    if r.get::<u8>().map_err(bad)? != ROLE_PARAMETERS
        || r.get::<u8>().map_err(bad)? != STATE_VERSION
    {
        return Err(MALFORMED);
    }
    let config = Config {
        shared: r.get().map_err(bad)?,
        tuning: r.get().map_err(bad)?,
        market_json: r.get().map_err(bad)?,
        market: r.get().map_err(bad)?,
    };
    if !r.is_empty() {
        return Err(MALFORMED);
    }
    Ok(config)
}

fn body_json(body: &[u8]) -> Result<Value> {
    json::abi(body).ok_or(MALFORMED)
}

/// N4: an exact lowercase 32-byte hex field.
fn hex32(v: &Value) -> Result<[u8; 32]> {
    v.str()
        .filter(|s| s.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        .and_then(|_| v.hex::<32>())
        .ok_or(MALFORMED)
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.is_deploy() || input.message.is_callback() {
        return Err(status::MALFORMED);
    }
    let mut s = read(input.state)?;
    let mut out = Out::new();
    let me = addr(input.destination);
    let m = input.message.method_id();
    if m == method::RECEIVE {
        common::empty_json(input.message.body())?;
        return Ok(out.finish_raw(s.to_bytes()));
    }
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    if ![
        method::PARAMS_SET_TUNING,
        method::PARAMS_SET_MARKET,
        method::PARAMS_SET_BOOK_CODE,
    ]
    .contains(&m)
    {
        return Err(status::MALFORMED);
    }
    // N1: only the GOSH multisig.
    if sender != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    let v = body_json(input.message.body())?;
    match m {
        method::PARAMS_SET_TUNING => {
            let [tuning] = v.fields(["tuning"]).ok_or(MALFORMED)?;
            tuning_ok(tuning).ok_or(MALFORMED)?;
            s.tuning = tuning.compact();
            event_fits(
                event::PARAMS_TUNING,
                &[("tuning", EventValue::Data(s.tuning.clone()))],
            )?;
            out.event(
                event::PARAMS_TUNING,
                &[me],
                &[("tuning", EventValue::Data(s.tuning.clone()))],
            );
        }
        method::PARAMS_SET_MARKET => {
            let [market] = v.fields(["market"]).ok_or(MALFORMED)?;
            s.market = market_values(market).ok_or(MALFORMED)?;
            s.market_json = market.compact();
            publish_market(&mut out, me, &s.market_json)?;
        }
        // K4/N4: the approved Book selection is the internal ring event
        // itself; nothing else is stored.
        _ => {
            let [selected, hash] = v
                .fields(["selected_code_id", "code_hash"])
                .ok_or(MALFORMED)?;
            let fields = [
                ("code_hash", EventValue::Data(hex32(hash)?.to_vec())),
                (
                    "selected_code_id",
                    EventValue::Data(hex32(selected)?.to_vec()),
                ),
            ];
            event_fits(event::PARAMS_BOOK_CODE, &fields)?;
            out.events.push(EventIntent {
                input_index: 0,
                kind: EventKind::Internal,
                event_class: BOOK_CODE_EVENT_CLASS,
                event_name: event::PARAMS_BOOK_CODE.into(),
                topics: vec![me.0.to_vec()],
                fields_binary: common::event_fields(&fields),
            });
        }
    }
    Ok(out.finish_raw(s.to_bytes()))
}

fn event_fits(name: &str, fields: &[(&str, EventValue)]) -> Result<()> {
    if event_bytes(name, 1, fields) > MAX_EVENT_BYTES {
        Err(MALFORMED)
    } else {
        Ok(())
    }
}

fn publish_market(out: &mut Out, me: tee_market_api::Address, market: &[u8]) -> Result<()> {
    let fields = [("market", EventValue::Data(market.to_vec()))];
    event_fits(event::PARAMS_MARKET, &fields)?;
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: MARKET_EVENT_CLASS,
        event_name: event::PARAMS_MARKET.into(),
        topics: vec![me.0.to_vec()],
        fields_binary: common::event_fields(&fields),
    });
    Ok(())
}

fn tuning_ok(t: &Value) -> Option<()> {
    let [pause, recovery, ahead, window] = t.fields([
        "pause_threshold",
        "recovery_share_percent",
        "deal_ahead",
        "rank_window_s",
    ])?;
    let [a, b, c] = pause.fields(["min_requests", "ratio_percent", "margin_points"])?;
    a.u32_at_least(0)?;
    b.u32_at_least(0)?;
    c.u32_at_least(0)?;
    recovery.u32_at_least(0).filter(|r| *r <= 100)?;
    ahead.u32_at_least(1)?;
    window.u32_at_least(1)?;
    Some(())
}

/// N2/N3 and Sandbox X11: the seven market fields, or the historical six
/// without `referral_bp`, which then is zero.
fn market_values(m: &Value) -> Option<MarketValues> {
    const SIX: [&str; 6] = [
        "offer_lifetime_s",
        "closing_s",
        "stream_idle_s",
        "book_keep",
        "top_up",
        "commission_bp",
    ];
    let (six, referral_bp) = match m.fields([
        SIX[0],
        SIX[1],
        SIX[2],
        SIX[3],
        SIX[4],
        SIX[5],
        "referral_bp",
    ]) {
        Some([a, b, c, d, e, f, r]) => (
            [a, b, c, d, e, f],
            r.u32_at_least(0).filter(|v| *v <= 10_000)?,
        ),
        None => (m.fields(SIX)?, 0),
    };
    let [offer, closing, idle, keep, top_up, commission_bp] = six;
    Some(MarketValues {
        offer_lifetime_s: offer.u32_at_least(1)?,
        closing_s: closing.u32_at_least(900)?,
        stream_idle_s: idle.u32_at_least(1)?,
        book_keep: keep.num()?,
        top_up: top_up.num()?,
        commission_bp: commission_bp.u32_at_least(0).filter(|v| *v <= 10_000)?,
        referral_bp,
    })
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(Parameters, arena_bytes = 3_145_728);

#[cfg(test)]
mod tests;

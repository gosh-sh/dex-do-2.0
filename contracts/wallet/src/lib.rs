#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::crypto::{sha256, verify_strict};
use common::{addr, args, avm, internal_caller, now, respond, Out, Result};
use tee_market_api::mamaboard::{series_class, series_of, MAX_LEVEL};
use tee_market_api::status;
use tee_market_api::{
    event, evidence, k1, method, platform, Address, BoostsCounts, BoostsPaidArgs, DealEndedArgs,
    DealOpenedArgs, Decode, DecodeError, Encode, Hash, ModuleRegistration, OfferNotice, OrderArgs,
    PaidArgs, PaidDeployment, PendingDeployment, PublicKey, Reader, Registration, SellArgs,
    SendArgs, Shared, WalletState, WithdrawArgs, BOOSTS_ROOT_FUNDING, CALLBACK_FEE, DEAL_BUYER,
    DEAL_SELLER, MINING_FUEL, MODULE_REGISTRATION_LEN, REGISTRATION_LEN, ROLE_WALLET,
    SHELL_CURRENCY_ID,
};

/// AVM event ID of `tee.params.market`.
const MARKET_EVENT_CLASS: u64 = 0x0fdd_0f8e_b92c_016d;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Account {
    Wallet(Box<WalletState>),
}

impl Encode for Account {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Account::Wallet(w) => {
                ROLE_WALLET.encode(out);
                w.encode(out);
            }
        }
    }
}

impl Decode for Account {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        match r.get::<u8>()? {
            ROLE_WALLET => Ok(Account::Wallet(Box::new(r.get()?))),
            _ => Err(DecodeError::Invalid),
        }
    }
}

struct WalletInit {
    shared: Shared,
    key: PublicKey,
}

/// K1: init `ids`, owner `gosh`, salt the key.
fn wallet_init(deploy: &avm_contract_sdk::DeployInput<'_>) -> Option<WalletInit> {
    Some(WalletInit {
        shared: common::k1::shared(deploy.init_data(), deploy.owner_id())?,
        key: deploy.salt().try_into().ok()?,
    })
}

/// K1: the Boosts code this wallet deploys, the BLAKE3 of the Boosts'
/// `contract.wasm` and `contract.descriptor`. `.github/market-contracts.sh
/// build` fails when the built Boosts differs from these literals.
pub const BOOSTS_WASM_HASH: [u8; 32] =
    k1::hex32("3495bdffa4a15bf3efe7ff7eff4824a81b9401e1367cfd8bfdd4b275d2c2d478");
pub const BOOSTS_DESCRIPTOR_HASH: [u8; 32] =
    k1::hex32("8e718f010c0816d3123975ae573485fb4141b96709e9311b621618ac99259864");

/// The Boosts code of `BOOSTS_WASM_HASH` and `BOOSTS_DESCRIPTOR_HASH`.
pub fn boosts_code() -> tee_market_api::StreamCode {
    k1::child_code(&BOOSTS_WASM_HASH, &BOOSTS_DESCRIPTOR_HASH)
}

pub struct Wallet;

impl Contract for Wallet {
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
    let migrate_boosts = match input.message.method_id() {
        0 => false,
        method::INIT_WITH_MIGRATION => true,
        _ => return Err(status::MALFORMED),
    };
    // K1: the key holder deploys its wallet by an external message signed
    // with the key of the salt. Its unused copy (K2, line 14) is an ordinary
    // wallet outside its K1 place.
    let account = {
        let WalletInit { shared, key } = wallet_init(&deploy).ok_or(status::MALFORMED)?;
        // K1: the Boosts' address (from `ids`) and its deploy (this code's
        // literals) name one package.
        if shared.ids.packages.boosts != boosts_code().package_id {
            return Err(status::MALFORMED);
        }
        // The native signer must control the Wallet because Init permanently
        // chooses the mode of its sole Boosts.
        if input.caller != Caller::External(key) {
            return Err(status::UNAUTHORIZED);
        }
        {
            Account::Wallet(Box::new(WalletState {
                shared,
                key,
                nonce: 0,
                registration: None,
                machine: None,
                proven_hw: None,
                module: None,
                boosts_at: now(input),
                boosts_portions: [0; 3],
                boosts_epoch: 0,
                boosts_offers: 0,
                boosts_deals: 0,
                boosts_counts_due: false,
                boosts_purchase_receipts: 0,
                pending_deployment: None,
                paid_deployment: None,
                migrate_boosts,
            }))
        }
    };
    let mut out = Out::new();
    let Account::Wallet(w) = &account;
    let wallet = addr(input.destination);
    out.send_with_fuel(
        k1::boosts(&w.shared, &wallet),
        k1::wallet_deploy_method(w.migrate_boosts),
        common::shell(tee_market_api::BOOSTS_DEPLOY_FUNDING),
        k1::deploy_envelope(
            &boosts_code(),
            &wallet.account_id(),
            &k1::boosts_salt(),
            &k1::boosts_init(&w.shared),
        ),
        MINING_FUEL,
    );
    out.event(
        event::WALLET_CREATED,
        &[wallet],
        &[("pubkey", EventValue::Data(w.key.to_vec()))],
    );
    let mut output = out.finish(&account);
    if w.migrate_boosts {
        output
            .outbound_event_reads
            .push(boost_key_read(&w.shared, 0));
    }
    Ok(output)
}

fn boost_key_read(shared: &Shared, outbound_index: u32) -> EventReadEntry {
    EventReadEntry {
        outbound_index,
        reads: vec![InternalEventReadRequest {
            source: avm(k1::mining_root(shared)),
            event_class: tee_market_api::BOOST_PUBLIC_KEY_EVENT_CLASS,
        }],
    }
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_callback() {
        return Ok(callback(input));
    }
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    let Account::Wallet(mut w) = Account::from_bytes(input.state).map_err(|_| status::MALFORMED)?;
    let mut out = Out::new();
    let mut outbound_read = None;
    match input.message.method_id() {
        method::RECEIVE => {
            common::empty_json(input.message.body())?;
            received(input, &mut out)
        }
        method::WALLET_SEND => outbound_read = send(input, &mut w, &mut out)?,
        // K4/W1: the owner key's signed native upgrade. AVM checks ingress
        // replay and keeps the selected code within this wallet's package.
        method::CODE_UPGRADE => {
            let CanonicalMessage::External(m) = input.message else {
                return Err(status::UNAUTHORIZED);
            };
            if input.caller != Caller::External(w.key) {
                return Err(status::UNAUTHORIZED);
            }
            let intent = common::code_upgrade_intent(input)?;
            w.nonce = m.nonce;
            let mut output = out.finish(&Account::Wallet(w));
            output.code_upgrade_intent = Some(intent);
            return Ok(output);
        }
        method::TEE_VERIFIED => verified(input, &mut w, &mut out)?,
        method::WALLET_OFFER_ON | method::WALLET_OFFER_OFF => {
            common::shell_only(input.message.extra())?;
            let a: OfferNotice = args(input.message.body())?;
            if a.flags != 0 {
                return Err(status::MALFORMED);
            }
            if input.message.method_id() == method::WALLET_OFFER_OFF
                && (a.earned_from != 0 || a.earned_to != 0)
            {
                return Err(status::MALFORMED);
            }
            if internal_caller(input, status::UNAUTHORIZED)?
                != k1::book(&w.shared, &a.model_hash, a.flags)
            {
                return Err(status::UNAUTHORIZED);
            }
            w.boosts_offers = if input.message.method_id() == method::WALLET_OFFER_ON {
                w.boosts_offers.saturating_add(1)
            } else {
                w.boosts_offers.saturating_sub(1)
            };
            count_boosts(
                input,
                &mut w,
                &mut out,
                (a.earned_from != 0 || a.earned_to != 0).then_some((
                    a.earned_from,
                    a.earned_to,
                    a.endpoint,
                )),
            );
        }
        method::WALLET_DEAL_OPENED => {
            let a: DealOpenedArgs = args(input.message.body())?;
            deal_stream(input, &w, a.role, &a.model_hash)?;
            // Owner rule: only the seller's own offers and deals count for Boosts.
            if a.role == DEAL_SELLER {
                w.boosts_deals = w.boosts_deals.saturating_add(1);
                count_boosts(input, &mut w, &mut out, None);
            }
        }
        method::WALLET_DEAL_ENDED => {
            let a: DealEndedArgs = args(input.message.body())?;
            let stream = deal_stream(input, &w, a.role, &a.model_hash)?;
            if a.opened && a.role == DEAL_SELLER {
                w.boosts_deals = w.boosts_deals.saturating_sub(1);
                count_boosts(input, &mut w, &mut out, None);
            }
            out.event(
                event::DEAL_ENDED,
                &[addr(input.destination)],
                &[
                    ("refunded", EventValue::U128(a.refunded)),
                    ("stream", EventValue::Address(avm(stream))),
                ],
            );
        }
        method::WALLET_PAID => {
            common::shell_only(input.message.extra())?;
            let a: PaidArgs = args(input.message.body())?;
            let stream = deal_stream(input, &w, DEAL_SELLER, &a.model_hash)?;
            let t = a.totals;
            if t.amount == 0 || t.paid_n == 0 {
                return Err(status::MALFORMED);
            }
            // The stream's paid carries no money.  The wallet supplies all
            // Boosts rent and onward-message funding from its own balance;
            // an underfunded delivery is dropped immediately, never queued.
            let delivery = BoostsPaidArgs {
                stream,
                model_hash: a.model_hash,
                wallet_key: w.key,
                totals: t,
                provider_id: a.provider_id,
            };
            let _ = fund_boosts(
                input,
                &mut w,
                &mut out,
                0,
                Reach::None,
                Some(delivery),
                None,
            );
        }
        method::DEPLOY_ORDER_SUCCESS | method::DEPLOY_ORDER_FAILURE => {
            let unauthorized = status::UNAUTHORIZED;
            let nitro = k1::verifier(&w.shared, platform::NITRO);
            if Some(internal_caller(input, unauthorized)?) != nitro {
                return Err(unauthorized);
            }
            let success = input.message.method_id() == method::DEPLOY_ORDER_SUCCESS;
            if let Some(deployment) =
                deploy_answer(input.message.body(), addr(input.destination), success)
                    .ok_or(status::MALFORMED)?
            {
                accept_deployment(&mut w, &mut out, addr(input.destination), deployment);
            }
        }
        _ => return Err(status::MALFORMED),
    }
    let mut output = out.finish(&Account::Wallet(w));
    output.outbound_event_reads.extend(outbound_read);
    Ok(output)
}

/// Marks the wallet's counts for its Boosts and sends them as soon as the
/// wallet can pay the Boosts' rent up to now.
fn count_boosts(
    input: &MessageInput<'_>,
    w: &mut WalletState,
    out: &mut Out,
    earned: Option<(u64, u64, Hash)>,
) {
    w.boosts_counts_due = true;
    let _ = fund_boosts(input, w, out, 0, Reach::None, None, earned);
}

/// The most portions a Boosts holds: a full current and previous epoch.
const BOOSTS_MAX_PORTIONS: u32 = 2 * tee_market_api::MAX_CLAIM_PORTIONS as u32;

/// What an owner command sent to the Boosts through `wallet.send` does there
/// once its rent is paid.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// No owner command: only an actual counts/work message can pay rent.
    None,
    /// A real owner command that the Boosts may refuse.
    Command,
    /// `boosts.get_reward` with an empty body and SHELL only, which the Boosts
    /// cannot refuse: it rolls its epochs first.
    Signal,
    /// A Series IV purchase may retain this many receipt slots.
    Purchase(u8),
}

/// Rent funding rate from the fixed base bound and tracked record counts.
fn boosts_rate(w: &WalletState) -> u128 {
    let held = w
        .boosts_portions
        .iter()
        .fold(0u32, |a, n| a.saturating_add(*n))
        .min(BOOSTS_MAX_PORTIONS);
    let receipt_bytes =
        tee_market_api::BOOSTS_RECEIPT_BYTES * u128::from(w.boosts_purchase_receipts);
    let migration_bytes =
        tee_market_api::migration::BOOSTS_MIGRATION_RENT_BYTES * u128::from(w.migrate_boosts);
    tee_market_api::BOOSTS_RENT_BYTES
        + tee_market_api::BOOSTS_PORTION_BYTES * u128::from(held)
        + receipt_bytes
        + migration_bytes
}

/// Mirrors the Boosts' `roll`/`send_old` for a signal sent in block `block`:
/// a portion the Boosts files in reward epoch `e` is deleted by the first
/// signal of epoch `e + 2` or later. The Boosts files it by the block it
/// arrives in, at most one epoch after the wallet sent it, so the wallet
/// keeps a portion sent in epoch `e` until its signal of epoch `e + 3`.
fn roll_boosts(w: &mut WalletState, block: u64) {
    let epoch = block - block % tee_market_api::REWARD_EPOCH_BLOCKS;
    let shift = epoch.saturating_sub(w.boosts_epoch) / tee_market_api::REWARD_EPOCH_BLOCKS;
    let mut kept = [0; 3];
    for (i, n) in w.boosts_portions.iter().enumerate() {
        if let Some(j) = usize::try_from(shift)
            .ok()
            .and_then(|s| s.checked_add(i))
            .filter(|j| *j < kept.len())
        {
            kept[j] = *n;
        }
    }
    w.boosts_portions = kept;
    w.boosts_epoch = w.boosts_epoch.max(epoch);
}

/// The wallet's native SHELL balance.
fn balance(input: &MessageInput<'_>) -> u128 {
    common::amount_of(input.extra, SHELL_CURRENCY_ID)
}

/// Funds accrued rent on the first actual Boosts message. If counts are due,
/// they precede the delivery/command and carry the rent; otherwise that real
/// operation carries it. The returned amount is added to an owner command.
/// No actual message means no rent payment or clock advancement.
///
/// A work delivery requires all accrued rent and its fixed funding; otherwise
/// it is dropped without retaining work or sending a partial payment. Native
/// refusal retains actual collected rent and refunds the rest without rewinding
/// this clock. Rent uses the pre-operation stored portions and receipts.
fn fund_boosts(
    input: &MessageInput<'_>,
    w: &mut WalletState,
    out: &mut Out,
    keep: u128,
    reach: Reach,
    delivery: Option<BoostsPaidArgs>,
    earned: Option<(u64, u64, Hash)>,
) -> Option<u128> {
    if reach == Reach::None && delivery.is_none() && !w.boosts_counts_due && earned.is_none() {
        return Some(0);
    }
    let wallet = addr(input.destination);
    let boosts = k1::boosts(&w.shared, &wallet);
    let now = now(input);
    let spare = balance(input).saturating_sub(keep);
    let delivered = if delivery.is_some() {
        BOOSTS_ROOT_FUNDING
    } else {
        0
    };
    // G6: the fixed funding of each Boosts message this call may send, also
    // within the wallet's DApp: the counts and the work delivery.
    let routes = tee_market_api::MINING_ROUTE
        * (u128::from(w.boosts_counts_due || earned.is_some()) + u128::from(delivery.is_some()));
    let owed = boosts_rate(w).saturating_mul(now.saturating_sub(w.boosts_at).into());
    // B §5: the wallet funds an idle interval's trip to the root and back when
    // its balance also covers that; otherwise the counts still go and Boosts
    // asks the root from its own balance if it can.
    let idle = match earned {
        Some((_, _, endpoint))
            if endpoint != [0; 32]
                && spare
                    >= (delivered + routes).saturating_add(owed).saturating_add(
                        tee_market_api::BOOSTS_ROUTE + tee_market_api::ROOT_REPLY,
                    ) =>
        {
            tee_market_api::BOOSTS_ROUTE + tee_market_api::ROOT_REPLY
        }
        _ => 0,
    };
    let forward = delivered + routes + idle;
    let free = spare.saturating_sub(forward);
    let funded = forward <= spare && owed <= free;
    let mut next = w.clone();
    let mut rent = owed;
    if funded {
        next.boosts_at = next.boosts_at.max(now);
    }
    let counts = funded && (w.boosts_counts_due || earned.is_some());
    if funded {
        if reach == Reach::Signal || counts || delivery.is_some() {
            roll_boosts(&mut next, input.context.block_seq_no.into());
            if delivery.is_some() {
                next.boosts_portions[0] = next.boosts_portions[0].saturating_add(1);
            }
        }
        if let Reach::Purchase(receipts) = reach {
            // A refused purchase cannot prove that retained receipts disappeared,
            // so this bound only increases.
            next.boosts_purchase_receipts = next.boosts_purchase_receipts.max(receipts);
        }
    }
    if !funded {
        if let Some(d) = delivery {
            out.event(
                event::WALLET_BOOSTS_DROPPED,
                &[wallet],
                &[
                    ("amount", EventValue::U128(d.totals.amount)),
                    ("stream", EventValue::Address(avm(d.stream))),
                ],
            );
        }
        return None;
    }
    *w = next;
    if counts {
        w.boosts_counts_due = false;
        let c = BoostsCounts {
            offers: w.boosts_offers,
            deals: w.boosts_deals,
            earned_from: earned.map_or(0, |v| v.0),
            earned_to: earned.map_or(0, |v| v.1),
            endpoint: earned.map_or([0; 32], |v| v.2),
            wallet_key: w.key,
        };
        out.send_with_fuel(
            boosts,
            method::BOOSTS_COUNTS,
            if rent + idle > 0 {
                common::shell(rent + idle)
            } else {
                Vec::new()
            },
            c.to_body(),
            MINING_FUEL,
        );
        rent = 0;
    }
    if let Some(d) = delivery {
        out.send_with_fuel(
            boosts,
            method::BOOSTS_PAID,
            common::shell(delivered + rent),
            d.to_body(),
            MINING_FUEL,
        );
        rent = 0;
    }
    Some(rent)
}

/// Most currencies one `tee.received` lists, so that it stays within 500
/// bytes; a `receive` with more emits one event per this many.
const RECEIVED_PER_EVENT: usize = 16;

/// W2: `receive` (#19) accepts value from anyone and never fails. Design record 87:
/// `tee.received` names the sender (all zeros for an external message) and
/// what it brought, `amounts` = `u32le currency_id || u128le amount` each.
fn received(input: &MessageInput<'_>, out: &mut Out) {
    let from = match input.caller {
        Caller::Internal(a) => a,
        Caller::External(_) => AccountAddress {
            dapp_id: [0; 32],
            account_id: [0; 32],
        },
    };
    let me = addr(input.destination);
    let all: Vec<_> = input.message.extra().iter().collect();
    let mut chunks: Vec<&[_]> = all.chunks(RECEIVED_PER_EVENT).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    for chunk in chunks {
        let mut amounts = Vec::with_capacity(20 * chunk.len());
        for a in chunk {
            amounts.extend_from_slice(&a.currency_id.to_le_bytes());
            amounts.extend_from_slice(&a.amount.to_le_bytes());
        }
        out.event(
            event::RECEIVED,
            &[me],
            &[
                ("amounts", EventValue::Data(amounts)),
                ("from", EventValue::Address(from)),
            ],
        );
    }
}

/// W1: AVM owns ingress replay for the wallet address and the signing key.
/// Use the admitted nonce for event and callback correlation. The existing
/// state field still exposes the last executed owner command to readers.
fn send(
    input: &MessageInput<'_>,
    w: &mut WalletState,
    out: &mut Out,
) -> Result<Option<EventReadEntry>> {
    let unauthorized = status::UNAUTHORIZED;
    let CanonicalMessage::External(m) = input.message else {
        return Err(unauthorized);
    };
    if input.caller != Caller::External(w.key) {
        return Err(unauthorized);
    }
    let SendArgs { to, value, .. } = args(input.message.body())?;
    let value = value
        .iter()
        .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
        .fold(0u128, |s, v| s.saturating_add(v.amount));
    let outbound_read = execute(input, w, out)?;
    out.event(
        event::WALLET_SENT,
        &[addr(input.destination)],
        &[
            ("nonce", EventValue::U64(m.nonce)),
            ("to", EventValue::Address(avm(to))),
            ("value", EventValue::U128(value)),
        ],
    );
    w.nonce = m.nonce;
    Ok(outbound_read)
}

fn call_failed(out: &mut Out, me: Address, nonce: u64, code: u32, to: Address) {
    out.event(
        event::CALL_FAILED,
        &[me],
        &[
            ("nonce", EventValue::U64(nonce)),
            ("status", EventValue::U64(code.into())),
            ("to", EventValue::Address(avm(to))),
        ],
    );
}

fn callback(input: &MessageInput<'_>) -> MessageOutput {
    let mut out = Out::new();
    if let (CanonicalMessage::Internal(m), Caller::Internal(from)) = (input.message, input.caller) {
        if let Some(header) = m.callback.filter(|_| m.source == from) {
            let from = addr(from);
            let me = addr(input.destination);
            if header.status_code != 0 {
                call_failed(&mut out, me, m.method_id, header.status_code, from);
            }
            if let Ok(Account::Wallet(mut w)) = Account::from_bytes(input.state) {
                if let Some(mut pending) = w.pending_deployment.filter(|p| {
                    p.nonce == m.method_id && p.destination == from && p.order.is_none()
                }) {
                    if header.status_code != 0 {
                        w.pending_deployment = None;
                        return out.finish(&Account::Wallet(w));
                    }
                    if let Some(order) = m
                        .body
                        .try_into()
                        .ok()
                        .map(u64::from_le_bytes)
                        .filter(|n| *n != 0)
                    {
                        pending.order = Some(order);
                        pending.early = pending.early.filter(|result| result.order == order);
                        pending.conflict &= pending.early.is_some();
                        w.pending_deployment = Some(pending);
                        if let Some(result) = pending.early.filter(|_| !pending.conflict) {
                            accept_deployment(&mut w, &mut out, me, (result, false));
                        }
                        return out.finish(&Account::Wallet(w));
                    }
                }
            }
        }
    }
    let update = match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    };
    out.finish_update(update)
}

/// G12 and Sandbox X11.1: the B4 body with its optional extension, whose
/// `expected_w1_nonce` must equal the authenticated ingress nonce of this
/// signed `send`.
fn order_args(body: &[u8], ingress_nonce: u64) -> Result<()> {
    let args = OrderArgs::from_body(body).map_err(|_| status::MALFORMED)?;
    if args
        .covered
        .is_some_and(|covered| covered.expected_w1_nonce != ingress_nonce)
    {
        return Err(status::UNAUTHORIZED);
    }
    Ok(())
}

/// The effects of an authenticated `send`.
fn execute(
    input: &MessageInput<'_>,
    w: &mut WalletState,
    out: &mut Out,
) -> Result<Option<EventReadEntry>> {
    let unauthorized = status::UNAUTHORIZED;
    let ingress_nonce = match input.message {
        CanonicalMessage::External(m) => m.nonce,
        _ => return Err(unauthorized),
    };
    let SendArgs {
        to,
        method,
        value,
        fuel,
        mut body,
    } = args(input.message.body())?;
    // These signals are authoritative only after the wallet authenticates a
    // book/stream. Owner-controlled generic sending must not forge them.
    if matches!(method, method::BOOSTS_COUNTS | method::BOOSTS_PAID) {
        return Err(unauthorized);
    }
    if value
        .windows(2)
        .any(|p| p[0].currency_id >= p[1].currency_id)
    {
        return Err(status::MALFORMED);
    }
    let wallet = addr(input.destination);
    let attached = value
        .iter()
        .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
        .try_fold(0u128, |s, v| s.checked_add(v.amount))
        .ok_or(status::MALFORMED)?;
    if method == method::MINER_ORDER {
        if w.pending_deployment.is_some() {
            return Err(unauthorized);
        }
        w.pending_deployment = Some(PendingDeployment {
            nonce: ingress_nonce,
            destination: to,
            order: None,
            early: None,
            conflict: false,
        });
    }
    if method == method::ROOT_PROPOSE {
        return Err(status::UNAUTHORIZED);
    }
    let boosts = k1::boosts(&w.shared, &wallet);
    // Only Wallet Init may deploy Boosts. A generic send cannot deploy this
    // package even with different constructor data.
    if body.starts_with(b"ACDP")
        && body.get(40..72) == Some(w.shared.ids.packages.boosts.as_slice())
    {
        return Err(unauthorized);
    }
    let nackl = value
        .iter()
        .any(|c| c.currency_id == tee_market_api::NACKL_CURRENCY_ID && c.amount > 0);
    if matches!(
        method,
        method::BOOSTS_MIGRATION_CHECK_KEY
            | method::BOOSTS_MIGRATION_FUND
            | method::BOOSTS_MIGRATION_CANCEL
    ) && to != boosts
    {
        return Err(unauthorized);
    }
    if to == boosts && nackl && method != method::BOOSTS_MIGRATION_FUND {
        return Err(status::MALFORMED);
    }
    if method == method::BOOSTS_MIGRATION_CHECK_KEY {
        common::empty_body(&body)?;
    }
    if method == method::BOOSTS_PROPOSE {
        if to != k1::boosts(&w.shared, &wallet) {
            return Err(unauthorized);
        }
        let mut proposal: tee_market_api::Propose = args(&body)?;
        if proposal.amount == 0
            || !matches!(
                proposal.choice,
                tee_market_api::CHOICE_YES | tee_market_api::CHOICE_NO
            )
            || !tee_market_api::canonical_endpoint(&proposal.endpoint)
        {
            return Err(status::MALFORMED);
        }
        proposal.wallet_key = w.key;
        proposal.request_id = 0;
        // The authenticated body distinguishes owner-selected business funding
        // from the independently added accrued rent on this native message.
        body = tee_market_api::FundedPropose {
            proposal,
            business_funding: attached,
        }
        .to_body();
    }
    if method == method::BOOSTS_WITHDRAW {
        if to != k1::boosts(&w.shared, &wallet) {
            return Err(unauthorized);
        }
        if !body.is_empty() {
            common::empty_body(&body)?;
        }
        body = w.key.to_body();
    }
    let mut purchase_receipts = None;
    let mut catalog_reads = None;
    if method == method::BOOSTS_BUY {
        if to != k1::boosts(&w.shared, &wallet) {
            return Err(unauthorized);
        }
        if fuel != 0 || value.iter().any(|v| v.currency_id != SHELL_CURRENCY_ID) {
            return Err(status::MALFORMED);
        }
        let mut b: tee_market_api::BoostsBuyArgs = args(&body)?;
        // Boosts rejects out-of-range transitions before reading the catalog.
        catalog_reads = b
            .expected_level
            .checked_add(b.levels)
            .filter(|&level| level <= MAX_LEVEL)
            .map(|last| series_of(b.expected_level + 1)..=series_of(last));
        if b.levels == 1 && (72..MAX_LEVEL).contains(&b.expected_level) {
            purchase_receipts = Some(b.expected_level - 71);
        }
        // Preserve the owner's expected level and generation; only the wallet key
        // is authoritative here.
        b.wallet_key = w.key;
        body = b.to_body();
    }
    // The proposal must recognize this wallet's canonical Boosts.
    let vote_proposal = if method == method::BOOSTS_VOTE {
        let root = k1::mining_root(&w.shared);
        let mut v: tee_market_api::BoostsVote = args(&body)?;
        if to != k1::boosts(&w.shared, &wallet) || v.proposal.dapp_id() != root.dapp_id() {
            return Err(unauthorized);
        }
        v.wallet_key = w.key;
        body = v.to_body();
        Some((root, v.proposal))
    } else {
        None
    };
    if method == method::BOOSTS_VOTE_RECLAIM {
        let mut r: tee_market_api::BoostsVoteReclaim = args(&body)?;
        r.wallet_key = w.key;
        body = r.to_body();
    }
    if method == method::MARKET_SELL || method == method::STREAM_INVOICE {
        let now = now(input);
        let registration = w
            .registration
            .filter(|r| r.expires_at > now)
            .ok_or(status::NOT_ACTIVE)?;
        // W4: `sell` gets the wallet's key and registration; `invoice` only
        // the registration, since the stream knows its seller's wallet
        // (S1).
        let key_len = if method == method::MARKET_SELL { 32 } else { 0 };
        // The target call is itself one G12 ABI bytes value. Preserve its
        // four-byte outer length while replacing the wallet-authenticated
        // registration fields inside it.
        let raw_len = body
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes)
            .ok_or(status::MALFORMED)? as usize;
        if raw_len != body.len().saturating_sub(4) {
            return Err(status::MALFORMED);
        }
        let head = body
            .get_mut(4..4 + key_len + REGISTRATION_LEN)
            .ok_or(status::MALFORMED)?;
        head[..key_len].copy_from_slice(&w.key[..key_len]);
        head[key_len..].copy_from_slice(&registration.to_bytes());
        // G12: `sell` names the exact canonical endpoint (T section 4).
        if method == method::MARKET_SELL {
            args::<SellArgs>(&body)?;
        }
    }
    // W4 (design record 87): the module's wallet writes its stored registration over
    // the first 72 bytes of every `tee.deploy_answer`, whatever the caller put
    // there; the Nitro verifier trusts them only because this wallet sent them.
    if method == method::TEE_DEPLOY_ANSWER {
        let module = w.module.ok_or(status::NOT_ACTIVE)?;
        body.get_mut(..MODULE_REGISTRATION_LEN)
            .ok_or(status::MALFORMED)?
            .copy_from_slice(&module.to_bytes());
    }
    // Owner decision of 24.11.2026: `order` goes as the key holder signed it;
    // the book takes the buyer's wallet from the sender.
    if method == method::MARKET_ORDER {
        order_args(&body, ingress_nonce)?;
    }
    if method == method::MARKET_WITHDRAW {
        args::<WithdrawArgs>(&body)?;
    }
    // G11: the ingress-nonce callback reports an order result or returns an
    // unused reserve for a purchase or a send signed with a reserve.
    let callback = matches!(method, method::MINER_ORDER | method::BOOSTS_BUY) || fuel != 0;
    // G6: these market calls always propose a fixed receiver reserve. AVM
    // resolves the actual route. Other signed sends carry the owner's fuel.
    let fuel = match method {
        method::BOOSTS_BUY
        | method::BOOSTS_GET_REWARD
        | method::BOOSTS_PROPOSE
        | method::BOOSTS_VOTE
        | method::BOOSTS_VOTE_RECLAIM
        | method::BOOSTS_WITHDRAW
        | method::BOOSTS_MIGRATION_CHECK_KEY
        | method::BOOSTS_MIGRATION_SET
        | method::BOOSTS_MIGRATION_FUND
        | method::BOOSTS_MIGRATION_CANCEL
        | method::MINING_VOTE_FINALIZE
        | method::BOOK_ELIGIBILITY_SYNC => MINING_FUEL,
        _ => fuel,
    };
    // W5: AVM alone checks affordability and commits the signed send.
    // Only allocating a separate Boosts payment needs the remaining funds;
    // this is not a generic affordability check on the owner's send.
    let boosts_keep = || {
        attached
            .saturating_add(fuel)
            .saturating_add(if callback { CALLBACK_FEE } else { 0 })
    };
    let mut boosts_rent = 0;
    if to == k1::boosts(&w.shared, &wallet) {
        // An empty SHELL reward request cannot refuse and deletes old portions.
        // Withdrawal can refuse at the maximum board generation, which the
        // wallet cannot observe, so retain its portion bound conservatively.
        let rolls = method == method::BOOSTS_GET_REWARD
            && common::empty_body(&body).is_ok()
            && value.iter().all(|v| v.currency_id == SHELL_CURRENCY_ID);
        // A purchase can refuse on Boosts balance or expected state; keep its portion
        // rent ledger conservatively until a guaranteed roll/signal runs.
        let reach = if rolls {
            Reach::Signal
        } else if let Some(receipts) = purchase_receipts {
            Reach::Purchase(receipts)
        } else {
            Reach::Command
        };
        boosts_rent = fund_boosts(input, w, out, boosts_keep(), reach, None, None)
            .ok_or(status::NOT_COVERED)?;
    } else if method == method::MARKET_SELL || method == method::STREAM_INVOICE {
        // Only already-due real counts can carry rent here; an unrelated
        // sale/invoice creates no rent-only message or phantom paid-through time.
        let _ = fund_boosts(input, w, out, boosts_keep(), Reach::None, None, None);
    }
    let mut value: Vec<_> = value
        .iter()
        .map(|v| CurrencyAmount {
            currency_id: v.currency_id,
            amount: v.amount,
        })
        .collect();
    if boosts_rent > 0 {
        match value.binary_search_by_key(&SHELL_CURRENCY_ID, |v| v.currency_id) {
            Ok(i) => {
                value[i].amount = value[i]
                    .amount
                    .checked_add(boosts_rent)
                    .ok_or(status::NOT_COVERED)?
            }
            Err(i) => value.insert(
                i,
                CurrencyAmount {
                    currency_id: SHELL_CURRENCY_ID,
                    amount: boosts_rent,
                },
            ),
        }
    }
    let outbound_index = out.outbound.len() as u32;
    if callback {
        out.send_with_handler(to, method, value, body, fuel, ingress_nonce);
    } else {
        out.send_with_fuel(to, method, value, body, fuel);
    }
    if method == method::BOOSTS_MIGRATION_CHECK_KEY {
        return Ok(Some(boost_key_read(&w.shared, outbound_index)));
    }
    if let Some((root, proposal)) = vote_proposal {
        let mut reads = vec![
            InternalEventReadRequest {
                source: avm(root),
                event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
            },
            InternalEventReadRequest {
                source: avm(proposal),
                event_class: tee_market_api::MINING_VOTE_OPENED_EVENT_CLASS,
            },
        ];
        reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        return Ok(Some(EventReadEntry {
            outbound_index,
            reads,
        }));
    }
    if let Some(series) = catalog_reads {
        let source = avm(k1::mamaboard_catalog(&w.shared));
        return Ok(Some(EventReadEntry {
            outbound_index,
            reads: series
                .map(|series| InternalEventReadRequest {
                    source,
                    event_class: series_class(series),
                })
                .collect(),
        }));
    }
    // K1 books are roots of their DApps. The generic receive body cannot
    // distinguish other DApp roots from books.
    let book_receive = method == method::RECEIVE
        && to.account_id() == to.dapp_id()
        && to.dapp_id() != w.shared.gosh
        && to != wallet;
    let read_market = matches!(
        method,
        method::MARKET_SELL
            | method::MARKET_ORDER
            | method::STREAM_INVOICE
            | method::STREAM_REFUSAL
    ) || book_receive;
    Ok(read_market.then(|| {
        let parameters = avm(k1::parameters(&w.shared));
        let mut reads = vec![
            InternalEventReadRequest {
                source: parameters,
                event_class: MARKET_EVENT_CLASS,
            },
            InternalEventReadRequest {
                source: parameters,
                event_class: tee_market_api::BOOK_CODE_EVENT_CLASS,
            },
        ];
        // B §5: the book keeps up with the root's eligibility changes on
        // sells and orders, and an invoice can close a paid request whose
        // mining eligibility it takes from them.
        if matches!(
            method,
            method::MARKET_SELL | method::MARKET_ORDER | method::STREAM_INVOICE
        ) {
            reads.push(InternalEventReadRequest {
                source: avm(k1::mining_root(&w.shared)),
                event_class: tee_market_api::ELIGIBILITY_EVENT_CLASS,
            });
        }
        // The AVM takes a message's reads in ascending source and class.
        reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        EventReadEntry {
            outbound_index,
            reads,
        }
    }))
}

/// K1 line 11: a stream is proven by its DApp: only a book deploys in its
/// DApp, so a sender there other than the book is one of its streams, which
/// sends deal signals only to its two parties, each with its role.
fn deal_stream(
    input: &MessageInput<'_>,
    w: &WalletState,
    role: u8,
    model_hash: &Hash,
) -> Result<Address> {
    let unauthorized = status::UNAUTHORIZED;
    let caller = internal_caller(input, unauthorized)?;
    if role != DEAL_BUYER && role != DEAL_SELLER {
        return Err(status::MALFORMED);
    }
    // N2: only books with flags 0; a stream's messages carry no flags.
    let book = k1::book(&w.shared, model_hash, 0);
    if caller.dapp_id() != book.dapp_id() || caller == book {
        return Err(unauthorized);
    }
    Ok(caller)
}

/// W6: the checked answer and whether it is a TDA2 mode 1 recheck of a delivered daughter.
fn deploy_answer(
    body: &[u8],
    wallet: Address,
    success: bool,
) -> Option<Option<(PaidDeployment, bool)>> {
    use common::json::{Kind, Value};

    let value = common::json::abi(body)?;
    let Kind::Obj(fields) = &value.kind else {
        return None;
    };
    let get = |name: &[u8]| -> Option<&Value> {
        fields
            .iter()
            .find(|(key, _)| key.as_slice() == name)
            .map(|(_, value)| value)
    };
    let operator = get(b"operator")?.hex()?;
    let order = get(b"order")?.num()?;
    let key = get(b"module_pubkey")?.hex::<32>()?;
    let signed = common::json::hex_vec(get(b"answer")?.str()?)?;
    get(b"answer_sig")?.hex::<64>()?;
    // TDA2 inserts the daughter fields (order contract, provider, release, generation,
    // mode, original answer, Boot) after `attempt`; its mode is 0 delivery or 1 recheck.
    let (daughter, recheck) = match signed.get(..4)? {
        b"TDA1" => (0, false),
        b"TDA2" => (171, *signed.get(250)? == 1),
        _ => return None,
    };
    if signed.get(4..36)? != key
        || signed.get(68..132)? != wallet.0
        || signed.get(132..140)? != order.to_be_bytes()
    {
        return None;
    }

    let mut rest = Reader::new(signed.get(144 + daughter..)?);
    let count = rest.get::<u8>().ok()?;
    for _ in 0..count {
        rest.get::<u8>().ok()?;
        let length = rest.get::<u8>().ok()?;
        rest.bytes(length.into()).ok()?;
    }
    let kind = rest.get::<u8>().ok()?;
    if !success {
        return (kind == 1 && order != 0 && !recheck).then_some(None);
    }
    if kind != 0 {
        return None;
    }
    let cert = tee_market_api::DeployCert(rest.get().ok()?);
    let cert = cert.fields()?;
    let length = rest.get::<u8>().ok()?;
    let machine_id = rest.bytes(length.into()).ok()?;
    let hw_identity = get(b"hw_identity")?.hex()?;
    if machine_id.is_empty()
        || cert.machine_id_sha256 != sha256(machine_id)
        || cert.hw_identity != hw_identity
        || cert.module_pubkey != key
        || signed.get(36..68)? != cert.module_release_id
    {
        return None;
    }
    Some(Some((
        PaidDeployment {
            operator,
            order,
            provider: cert.provider,
            machine_id_sha256: cert.machine_id_sha256,
            deployed_at: cert.deployed_at,
            hw_identity,
            nitro_epoch: get(b"nitro_epoch")?.num()?,
        },
        recheck,
    )))
}

fn accept_deployment(
    w: &mut WalletState,
    out: &mut Out,
    wallet: Address,
    (mut result, recheck): (PaidDeployment, bool),
) {
    // A miner recheck (order 0) or a daughter recheck (TDA2 mode 1, the original order)
    // updates the original paid deployment of the same identity, without a new order.
    if result.order == 0 || recheck {
        let Some(last) = w.paid_deployment else {
            return;
        };
        if (recheck && result.order != last.order)
            || (result.operator, result.provider, result.machine_id_sha256)
                != (last.operator, last.provider, last.machine_id_sha256)
            || result.deployed_at <= last.deployed_at
            || result.nitro_epoch < last.nitro_epoch
        {
            return;
        }
        result.order = last.order;
    } else {
        let Some(mut pending) = w
            .pending_deployment
            .filter(|p| p.destination == k1::order_of(&w.shared, &result.operator))
        else {
            return;
        };
        if w.paid_deployment.is_some_and(|last| {
            (last.operator == result.operator && result.order <= last.order)
                || result.nitro_epoch < last.nitro_epoch
                || ((result.operator, result.provider, result.machine_id_sha256)
                    == (last.operator, last.provider, last.machine_id_sha256)
                    && result.deployed_at <= last.deployed_at)
        }) {
            return;
        }
        if pending.order.is_some_and(|order| result.order != order) {
            return;
        }
        if let Some(early) = pending.early {
            if result.order < early.order
                || (result.order == early.order
                    && (result.deployed_at < early.deployed_at
                        || result.nitro_epoch < early.nitro_epoch))
            {
                return;
            }
            if result.order == early.order && result.deployed_at == early.deployed_at {
                pending.conflict |= result != early;
                if pending.conflict {
                    w.pending_deployment = Some(pending);
                    return;
                }
            }
        }
        if pending.order.is_none() {
            pending.early = Some(result);
            pending.conflict = false;
            w.pending_deployment = Some(pending);
            return;
        }
        w.pending_deployment = None;
    }
    w.machine = Some((result.hw_identity, result.nitro_epoch));
    w.paid_deployment = Some(result);
    out.event(
        event::MACHINE,
        &[wallet],
        &[
            ("hw_identity", EventValue::Data(result.hw_identity.to_vec())),
            ("nitro_epoch", EventValue::U64(result.nitro_epoch)),
        ],
    );
}

/// W3, `evidence = module`: a deployment module's registration in its own
/// wallet, only from the Nitro verifier contract (design record 87).
fn module_verified(
    input: &MessageInput<'_>,
    w: &mut WalletState,
    out: &mut Out,
    caller: Address,
    v: &common::wire::Verified,
) -> Result<()> {
    if k1::verifier(&w.shared, platform::NITRO) != Some(caller) {
        return Err(status::UNAUTHORIZED);
    }
    let b = &v.binding;
    let owner = b.owner_contract;
    let digest = sha256(&b.preimage());
    if v.tee.miner_pubkey != w.key
        || b.miner_pubkey != w.key
        || v.submitter != owner
        || owner.dapp_id() != owner.account_id()
        || v.binding_hash != digest
        || b.network != w.shared.gosh
        || !verify_strict(&b.miner_pubkey, &digest, &b.miner_sig)
    {
        return Err(status::BAD_BINDING);
    }
    let m = ModuleRegistration {
        operator: owner.account_id(),
        release_id: v.tee.release_id,
        nitro_epoch: v.nitro_epoch,
    };
    w.module = Some(m);
    out.event(
        event::MODULE_ACTIVE,
        &[addr(input.destination)],
        &[
            ("module_pubkey", EventValue::Data(w.key.to_vec())),
            ("nitro_epoch", EventValue::U64(m.nitro_epoch)),
            ("operator", EventValue::Data(m.operator.to_vec())),
            ("release_id", EventValue::Data(m.release_id.to_vec())),
        ],
    );
    Ok(())
}

fn verified(input: &MessageInput<'_>, w: &mut WalletState, out: &mut Out) -> Result<()> {
    let unauthorized = status::UNAUTHORIZED;
    let caller = internal_caller(input, unauthorized)?;
    if ![platform::SNP, platform::TDX, platform::NITRO]
        .iter()
        .any(|p| k1::verifier(&w.shared, *p) == Some(caller))
    {
        return Err(unauthorized);
    }
    let v = common::wire::read_verified(input.message.body(), sha256).ok_or(status::MALFORMED)?;
    if platform::name(v.tee.platform).is_none() {
        return Err(status::MALFORMED);
    }
    if v.evidence == evidence::MODULE {
        return module_verified(input, w, out, caller, &v);
    }
    let me = addr(input.destination);
    let b = &v.binding;
    let digest = sha256(&b.preimage());
    if v.submitter != me
        || v.binding_hash != digest
        || b.owner_contract != me
        || b.network != w.shared.gosh
        || b.miner_pubkey != v.tee.miner_pubkey
        || !verify_strict(&b.miner_pubkey, &digest, &b.miner_sig)
    {
        return Err(status::BAD_BINDING);
    }
    let attested = v.tee.platform == platform::TDX || v.tee.platform == platform::SNP;
    if attested && (v.tee.wallet_ed25519 != Some(w.key) || v.tee.tls_spki_sha256.is_none()) {
        return Err(status::BAD_MANIFEST);
    }
    // W3 (design record 87): `vlek`, or `none` for the machine a deployment answer
    // named (`machine`, W6) or a `none` registration proved (`proven_hw`),
    // each with the verifier's current `nitro_epoch` (K4).
    let seen = Some((v.tee.hw_identity, v.nitro_epoch));
    let matched = v.evidence == evidence::NONE && (w.machine == seen || w.proven_hw == seen);
    if attested && v.evidence != evidence::VLEK && !matched {
        return Err(status::NO_PROVIDER_EVIDENCE);
    }
    let now = now(input);
    let r = Registration {
        miner_pubkey: v.tee.miner_pubkey,
        tls_spki_sha256: v.tee.tls_spki_sha256.unwrap_or([0; 32]),
        platform: v.tee.platform,
        release_id: v.tee.release_id,
        issued_at: now,
        expires_at: v.expires_at,
    };
    w.registration = Some(r);
    if attested {
        w.proven_hw = if matched { seen } else { None };
    }
    out.event(
        event::REGISTRATION,
        &[me],
        &[
            ("expires_at", EventValue::U64(r.expires_at)),
            ("issued_at", EventValue::U64(r.issued_at)),
            ("miner_pubkey", EventValue::Data(r.miner_pubkey.to_vec())),
            (
                "platform",
                EventValue::Data(
                    platform::name(r.platform)
                        .ok_or(status::MALFORMED)?
                        .to_vec(),
                ),
            ),
            ("release_id", EventValue::Data(r.release_id.to_vec())),
            (
                "tls_spki_sha256",
                EventValue::Data(r.tls_spki_sha256.to_vec()),
            ),
            ("wallet_pubkey", EventValue::Data(w.key.to_vec())),
        ],
    );
    Ok(())
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(Wallet, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;

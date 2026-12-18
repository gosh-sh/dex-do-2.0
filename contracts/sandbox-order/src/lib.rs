//! The independent Sandbox Order Contract of GOSH Sandbox §§2, 4 and 5: one
//! customer-owned order in its own DApp, PENDING -> ACTIVE -> CLOSED or
//! PENDING -> CLOSED.
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::{addr, amount_of, avm, now, respond, shell, Out, Result, FUEL};
use sandbox_records::crypto::{blake3, sha256, verify_strict};
use sandbox_records::sbc3::{self, Carrier, Certificate};
use sandbox_records::{
    AuthorizeOrder, Delivery, OrderInit, Record, SandboxReferral, SandboxRekey,
    SandboxReleaseDaughter, Session,
};
use tee_market_api::{method, status, Address, PAYOUT_FEE, SHELL_CURRENCY_ID};

pub const CREATED: &str = "tee.sandbox.order_created";
pub const DELIVERED: &str = "tee.sandbox.lease_delivered";
pub const CLOSED: &str = "tee.sandbox.lease_closed";
pub const RELEASE_REQUESTED: &str = "tee.sandbox.release_requested";
pub const CALL_FAILED: &str = "tee.call.failed";
pub const REKEY: &str = "tee.sandbox.rekey";
pub const ORDER_AUTHORIZED: &str = "tee.sandbox.order_authorized";
pub const REFUND_SENT: &str = "tee.sandbox.refund_sent";

/// AVM method and event ids: the first 8 bytes of BLAKE3 of the name, little-endian.
pub fn id(name: &str) -> u64 {
    let h = blake3(name.as_bytes());
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

pub const SANDBOX_CLOSE: &str = "sandbox.close";
pub const SANDBOX_SWEEP: &str = "sandbox.sweep";
pub const SANDBOX_RELEASE_DAUGHTER: &str = "sandbox.release_daughter";
pub const ORDER_RELEASE_DAUGHTER: &str = "miner.order.release_daughter";
pub const SANDBOX_REKEY: &str = "sandbox.rekey";
pub const SANDBOX_AUTHORIZE_ORDER: &str = "sandbox.authorize_order";
pub const MARKET_SANDBOX_REFERRAL: &str = "market.sandbox_referral";

pub const PUBLICATION: u8 = 0;
pub const PENDING: u8 = 1;
pub const ACTIVE: u8 = 2;
pub const CLOSED_PHASE: u8 = 3;

/// The order's state: the immutable facts of its funded init, including the
/// one selected seller wallet and its K1 identity opening, and, after delivery,
/// the Delivery digest, paid interval and current native rekey binding
/// (Extensions X12), and the committed covered purchase authorizations
/// (Extensions X7.1, X11.5). A publication keeps only its phase byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub phase: u8,
    pub network: [u8; 32],
    pub vector: sbc3::Vector,
    /// The customer key, salt nonce and BLAKE3 of the init data: the Order's K1 opening that
    /// `market.sandbox_referral` carries (Extensions X7.1).
    pub customer_pubkey: [u8; 32],
    pub nonce: [u8; 32],
    pub init_hash: [u8; 32],
    pub customer_wallet: [u8; 64],
    pub terms_sha256: [u8; 32],
    /// H(Terms.inference_policy) exactly when `inference = true`, compared with the
    /// delivered Session.
    pub inference_policy_sha256: Option<[u8; 32]>,
    /// Terms.referral_policy.covered.
    pub covered: bool,
    pub profile: sandbox_records::Profile,
    pub minutes: u64,
    pub rent: u128,
    pub init_time: u64,
    /// Terms.seller_wallet: the only wallet whose delivery the order accepts.
    pub seller_wallet: [u8; 64],
    pub delivery_sha256: [u8; 32],
    pub starts_at: u64,
    pub ends_at: u64,
    /// Extensions X12: the current native rekey binding, set at delivery to generation 0,
    /// H(Delivery), H(original Session) and its SPKI.
    pub current_generation: u64,
    pub current_binding_sha256: [u8; 32],
    pub current_session_sha256: [u8; 32],
    pub current_spki_sha256: [u8; 32],
    /// Extensions X7.1: H(CoveredOrder) of each committed one-use purchase authorization and
    /// whether its `market.sandbox_referral` notification was proved refused.
    pub authorizations: Vec<([u8; 32], bool)>,
}

/// The fixed part of the state; the authorization entries follow it.
pub const STATE_LEN: usize = 1
    + 32
    + sbc3::VECTOR_LEN
    + 3 * 32
    + 64
    + 32
    + 33
    + 1
    + 24
    + 8
    + 16
    + 8
    + 64
    + 32
    + 8
    + 8
    + 8
    + 3 * 32
    + 1;

/// One authorization entry: the digest and its refused byte (0 or 1).
pub const AUTHORIZATION_LEN: usize = 33;

impl State {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(STATE_LEN);
        o.push(self.phase);
        o.extend_from_slice(&self.network);
        o.extend_from_slice(&self.vector);
        o.extend_from_slice(&self.customer_pubkey);
        o.extend_from_slice(&self.nonce);
        o.extend_from_slice(&self.init_hash);
        o.extend_from_slice(&self.customer_wallet);
        o.extend_from_slice(&self.terms_sha256);
        o.push(self.inference_policy_sha256.is_some().into());
        o.extend_from_slice(&self.inference_policy_sha256.unwrap_or_default());
        o.push(self.covered.into());
        o.extend_from_slice(&self.profile.vcpu.to_le_bytes());
        o.extend_from_slice(&self.profile.ram_mib.to_le_bytes());
        o.extend_from_slice(&self.profile.disk_mib.to_le_bytes());
        o.extend_from_slice(&self.minutes.to_le_bytes());
        o.extend_from_slice(&self.rent.to_le_bytes());
        o.extend_from_slice(&self.init_time.to_le_bytes());
        o.extend_from_slice(&self.seller_wallet);
        o.extend_from_slice(&self.delivery_sha256);
        o.extend_from_slice(&self.starts_at.to_le_bytes());
        o.extend_from_slice(&self.ends_at.to_le_bytes());
        o.extend_from_slice(&self.current_generation.to_le_bytes());
        o.extend_from_slice(&self.current_binding_sha256);
        o.extend_from_slice(&self.current_session_sha256);
        o.extend_from_slice(&self.current_spki_sha256);
        // Read/drop the retired payment-receipt byte while preserving this state boundary.
        o.push(0);
        for (a, refused) in &self.authorizations {
            o.extend_from_slice(a);
            o.push(u8::from(*refused));
        }
        o
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < STATE_LEN
            || !(b.len() - STATE_LEN).is_multiple_of(AUTHORIZATION_LEN)
            || b[STATE_LEN..].chunks(AUTHORIZATION_LEN).any(|e| e[32] > 1)
            || !matches!(b[0], PENDING | ACTIVE | CLOSED_PHASE)
        {
            return None;
        }
        let mut at = 1;
        let mut take = |n: usize| {
            let s = &b[at..at + n];
            at += n;
            s
        };
        fn a<const N: usize>(s: &[u8]) -> [u8; N] {
            let mut o = [0; N];
            o.copy_from_slice(s);
            o
        }
        /// A presence byte, then the hash or 32 zero bytes.
        fn optional(s: &[u8]) -> Option<Option<[u8; 32]>> {
            match s[0] {
                0 if s[1..] == [0; 32] => Some(None),
                1 => Some(Some(a(&s[1..]))),
                _ => None,
            }
        }
        if !matches!(b[STATE_LEN - 1], 0 | 1) {
            return None;
        }
        Some(State {
            phase: b[0],
            network: a(take(32)),
            vector: a(take(sbc3::VECTOR_LEN)),
            customer_pubkey: a(take(32)),
            nonce: a(take(32)),
            init_hash: a(take(32)),
            customer_wallet: a(take(64)),
            terms_sha256: a(take(32)),
            inference_policy_sha256: optional(take(33))?,
            covered: match take(1)[0] {
                0 => false,
                1 => true,
                _ => return None,
            },
            profile: sandbox_records::Profile {
                vcpu: u64::from_le_bytes(a(take(8))),
                ram_mib: u64::from_le_bytes(a(take(8))),
                disk_mib: u64::from_le_bytes(a(take(8))),
            },
            minutes: u64::from_le_bytes(a(take(8))),
            rent: u128::from_le_bytes(a(take(16))),
            init_time: u64::from_le_bytes(a(take(8))),
            seller_wallet: a(take(64)),
            delivery_sha256: a(take(32)),
            starts_at: u64::from_le_bytes(a(take(8))),
            ends_at: u64::from_le_bytes(a(take(8))),
            current_generation: u64::from_le_bytes(a(take(8))),
            current_binding_sha256: a(take(32)),
            current_session_sha256: a(take(32)),
            current_spki_sha256: a(take(32)),
            authorizations: b[STATE_LEN..]
                .chunks(AUTHORIZATION_LEN)
                .map(|e| (a(&e[..32]), e[32] == 1))
                .collect(),
        })
    }
}

pub struct SandboxOrder;

impl Contract for SandboxOrder {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        if input.message.is_callback() {
            return callback(&input);
        }
        respond(&input, process(&input))
    }
}

fn balance(input: &MessageInput<'_>) -> u128 {
    amount_of(input.extra, SHELL_CURRENCY_ID)
}

/// Init (GOSH Sandbox §§2, 5): only the operational external deploy with the
/// canonical identity, the authorized customer and valid funded Terms
/// sets PENDING and emits the created event once. An external deploy with
/// empty init data is the inert K2 publication.
fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    let Caller::External(signer) = input.caller else {
        return Err(status::UNAUTHORIZED);
    };
    if deploy.init_data().is_empty() {
        return Ok(Out::new().finish_raw(alloc::vec![PUBLICATION]));
    }
    let init = OrderInit::from_canonical(deploy.init_data()).map_err(|_| status::MALFORMED)?;
    let terms = &init.terms;
    if !deploy.ui_name().is_empty() {
        return Err(status::MALFORMED);
    }
    let nonce: [u8; 32] = deploy
        .salt()
        .strip_prefix(sbc3::ORDER_SALT_PREFIX)
        .and_then(|n| n.try_into().ok())
        .ok_or(status::MALFORMED)?;
    if deploy.owner_id() != terms.customer_pubkey || signer != terms.customer_pubkey {
        return Err(status::UNAUTHORIZED);
    }
    let me = addr(input.destination);
    let derived = sbc3::order_address(
        &deploy.package_id(),
        &terms.customer_pubkey,
        &nonce,
        &blake3(deploy.init_data()),
    );
    if derived != me.0 {
        return Err(status::UNAUTHORIZED);
    }
    let rent = terms.rent().map_err(|_| status::MALFORMED)?;
    terms.minutes.checked_mul(60).ok_or(status::MALFORMED)?;
    if balance(input) < rent {
        return Err(status::NOT_COVERED);
    }
    let customer_wallet = sbc3::wallet(
        &init.network,
        &init.market_package_vector,
        &terms.customer_pubkey,
    )
    .map_err(|_| status::MALFORMED)?;
    let terms_sha256 = terms.sha256();
    let s = State {
        phase: PENDING,
        network: init.network,
        vector: init.market_package_vector,
        customer_pubkey: terms.customer_pubkey,
        nonce,
        init_hash: blake3(deploy.init_data()),
        customer_wallet,
        terms_sha256,
        inference_policy_sha256: terms.inference_policy_sha256(),
        covered: terms.referral_policy.covered,
        profile: terms.profile,
        minutes: terms.minutes,
        rent,
        init_time: now(input),
        seller_wallet: terms.seller_wallet,
        delivery_sha256: [0; 32],
        starts_at: 0,
        ends_at: 0,
        current_generation: 0,
        current_binding_sha256: [0; 32],
        current_session_sha256: [0; 32],
        current_spki_sha256: [0; 32],
        authorizations: Vec::new(),
    };
    let mut out = Out::new();
    let fields = common::event_fields(&[
        ("rent", EventValue::U128(rent)),
        ("terms_sha256", EventValue::Data(terms_sha256.to_vec())),
    ]);
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: id(CREATED),
        event_name: CREATED.into(),
        topics: alloc::vec![me.0.to_vec(), deploy.package_id().to_vec()],
        fields_binary: fields,
    });
    Ok(out.finish_raw(s.to_bytes()))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    // The publication keeps nothing and refuses every call (K2).
    let mut s = State::from_bytes(input.state).ok_or(status::UNAUTHORIZED)?;
    // Only ordinary internal messages; no external owner key (§2).
    let Caller::Internal(caller) = input.caller else {
        return Err(status::UNAUTHORIZED);
    };
    let caller = addr(caller);
    let body = input.message.body();
    let mut out = Out::new();
    match input.message.method_id() {
        method::RECEIVE => common::empty_json(body)?,
        method::STREAM_INVOICE => deliver(input, &mut s, caller, &mut out)?,
        m if m == id(SANDBOX_CLOSE) => close(input, &mut s, caller, &mut out)?,
        m if m == id(SANDBOX_SWEEP) => sweep(input, &s, caller, &mut out)?,
        m if m == id(SANDBOX_RELEASE_DAUGHTER) => release(input, &s, &mut out)?,
        m if m == id(SANDBOX_REKEY) => rekey(input, &mut s, caller, &mut out)?,
        m if m == id(SANDBOX_AUTHORIZE_ORDER) => authorize(input, &mut s, caller, &mut out)?,
        _ => return Err(status::MALFORMED),
    }
    Ok(out.finish_raw(s.to_bytes()))
}

/// One ordinary W2 payment; native execution commits the transfer with its state.
fn pay(out: &mut Out, to: Address, amount: u128) {
    out.send(
        to,
        method::RECEIVE,
        shell(amount),
        tee_market_api::RECEIVE_BODY.to_vec(),
    );
}

/// Deliver: W4 `stream.invoice` with SBC3 kind 1 and its Delivery opening
/// (GOSH Sandbox §§4-5).
fn deliver(input: &MessageInput<'_>, s: &mut State, sender: Address, out: &mut Out) -> Result<()> {
    let content =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    let carrier = Carrier::parse(content).map_err(|_| status::MALFORMED)?;
    if s.phase != PENDING {
        return Err(status::CLOSED);
    }
    // Only the first LEASE_DELIVERED on a PENDING order; ACCOUNT_FINAL is
    // inapplicable to a compute-only lease.
    if carrier.certificate[4] != sbc3::LEASE_DELIVERED {
        return Err(status::CLOSED);
    }
    let cert = Certificate::parse(&carrier.certificate).map_err(|_| status::BAD_CERT)?;
    let pre = &cert.preimage;
    // The actual internal sender is the K1 wallet of aux and the order's one selected seller.
    let wallet = sbc3::wallet(&s.network, &s.vector, &pre.aux).map_err(|_| status::MALFORMED)?;
    if sender.0 != wallet || wallet != s.seller_wallet {
        return Err(status::UNAUTHORIZED);
    }
    let chain_now = now(input);
    let reg = carrier.registration;
    if chain_now >= reg.expires_at() {
        return Err(status::NOT_ACTIVE);
    }
    let me = addr(input.destination).0;
    // max(init_time, stamp.issued_at) <= issued_at <= chain_now (Sandbox §5).
    if pre.scope != sbc3::scope(&s.network, &me, &wallet)
        || pre.issued_at < s.init_time
        || pre.issued_at < reg.issued_at()
        || pre.issued_at > chain_now
        || !cert.verify(&reg.miner_pubkey())
    {
        return Err(status::BAD_CERT);
    }
    let opening = carrier.delivery.ok_or(status::MALFORMED)?;
    let delivery = Delivery::from_canonical(opening).map_err(|_| status::MALFORMED)?;
    let digest = sha256(opening);
    let m = &delivery.manifest;
    if pre.digest != digest
        || m.network != s.network
        || m.lease != me
        || m.seller_wallet != wallet
        || m.parent_identity_sha256 != reg.identity_sha256()
    {
        return Err(status::BAD_CERT);
    }
    if m.terms_sha256 != s.terms_sha256
        || m.profile != s.profile
        || !m.observed_resources.covers(&s.profile)
        || m.inference.map(|i| i.inference_policy_sha256) != s.inference_policy_sha256
    {
        return Err(status::TERMS_CHANGED);
    }
    let ends_at = s
        .minutes
        .checked_mul(60)
        .and_then(|d| chain_now.checked_add(d))
        .ok_or(status::MALFORMED)?;
    pay(out, Address(wallet), s.rent);
    s.phase = ACTIVE;
    s.delivery_sha256 = digest;
    s.starts_at = chain_now;
    s.ends_at = ends_at;
    // Extensions X12: generation 0 is the original committed binding.
    s.current_binding_sha256 = digest;
    s.current_session_sha256 = m.sha256();
    s.current_spki_sha256 = m.tls_spki_sha256;
    out.event(
        DELIVERED,
        &[Address(me)],
        &[
            ("data_sha256", EventValue::Data(digest.to_vec())),
            ("ends_at", EventValue::U64(ends_at)),
            ("rent", EventValue::U128(s.rent)),
            ("seller_wallet", EventValue::Address(avm(Address(wallet)))),
            ("starts_at", EventValue::U64(chain_now)),
        ],
    );
    Ok(())
}

/// Close (`sandbox.close{}`): PENDING only by the customer wallet, which gets
/// R back; ACTIVE by the customer wallet at any time or anyone after the
/// paid end. CLOSED once. One ordinary W2 payment returns all remaining
/// customer-owned funds after this payment's fixed outgoing funding `PAYOUT_FEE`
/// (M G6); nothing left sends nothing.
fn close(input: &MessageInput<'_>, s: &mut State, caller: Address, out: &mut Out) -> Result<()> {
    if tee_market_api::codec::body_bytes(input.message.body()).ok() != Some(&b"{}"[..]) {
        return Err(status::MALFORMED);
    }
    let customer = caller.0 == s.customer_wallet;
    let chain_now = now(input);
    let delivered = match s.phase {
        PENDING if customer => false,
        PENDING => return Err(status::UNAUTHORIZED),
        ACTIVE if customer || chain_now >= s.ends_at => true,
        ACTIVE => return Err(status::UNAUTHORIZED),
        _ => return Err(status::CLOSED),
    };
    pay(out, Address(s.customer_wallet), 0);
    let refund = balance(input).saturating_sub(PAYOUT_FEE);
    if !delivered && refund < s.rent {
        return Err(status::NOT_COVERED);
    }
    if refund == 0 {
        *out = Out::new();
    } else {
        out.outbound[0].extra = shell(refund);
    }
    s.phase = CLOSED_PHASE;
    out.event(
        CLOSED,
        &[addr(input.destination)],
        &[
            ("closed_at", EventValue::U64(chain_now)),
            ("delivered", EventValue::U64(delivered.into())),
            ("refund", EventValue::U128(refund)),
        ],
    );
    Ok(())
}

/// Sweep (`sandbox.sweep{}`): only the fixed customer on CLOSED receives
/// the actual remaining balance after the ordinary payment's fixed outgoing
/// funding `PAYOUT_FEE` (M G6).
fn sweep(input: &MessageInput<'_>, s: &State, caller: Address, out: &mut Out) -> Result<()> {
    if tee_market_api::codec::body_bytes(input.message.body()).ok() != Some(&b"{}"[..]) {
        return Err(status::MALFORMED);
    }
    if caller.0 != s.customer_wallet {
        return Err(status::UNAUTHORIZED);
    }
    if s.phase != CLOSED_PHASE {
        return Err(status::NOT_READY);
    }
    pay(out, Address(s.customer_wallet), 0);
    let amount = balance(input)
        .checked_sub(PAYOUT_FEE)
        .filter(|a| *a > 0)
        .ok_or(status::NOT_COVERED)?;
    out.outbound[0].extra = shell(amount);
    out.event(
        REFUND_SENT,
        &[addr(input.destination)],
        &[("amount", EventValue::U128(amount))],
    );
    Ok(())
}

/// The committed Delivery opening of an ACTIVE order before its paid end: its exact canonical
/// bytes open the stored digest (Extensions X7.1, X12).
fn committed(input: &MessageInput<'_>, s: &State, delivery: &Delivery) -> Result<()> {
    if s.phase != ACTIVE || now(input) >= s.ends_at {
        return Err(status::CLOSED);
    }
    if delivery.sha256() != s.delivery_sha256 {
        return Err(status::MALFORMED);
    }
    Ok(())
}

/// Extensions X12 `sandbox.rekey{delivery,record,signature,session}` from the selected seller's
/// fixed wallet: the next generation of the same committed delivery, signed by its original
/// accounting key, whose Session differs from the original only in `boot_sha256`,
/// `tls_spki_sha256` and `endpoint` (Interfaces §4.4), with a new SPKI. An identical committed
/// successor has no second effect; another generation or predecessor refuses.
fn rekey(input: &MessageInput<'_>, s: &mut State, caller: Address, out: &mut Out) -> Result<()> {
    if caller.0 != s.seller_wallet {
        return Err(status::UNAUTHORIZED);
    }
    let raw =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    let r = SandboxRekey::from_canonical(raw).map_err(|_| status::MALFORMED)?;
    committed(input, s, &r.delivery)?;
    let me = addr(input.destination).0;
    let record = &r.record;
    let binding = record.sha256();
    if record.network != s.network
        || record.lease != me
        || record.delivery_sha256 != s.delivery_sha256
    {
        return Err(status::MALFORMED);
    }
    if record.generation == s.current_generation && binding == s.current_binding_sha256 {
        return Ok(());
    }
    if record.generation != s.current_generation.wrapping_add(1)
        || record.previous_binding_sha256 != s.current_binding_sha256
    {
        return Err(status::CLOSED);
    }
    let original = &r.delivery.manifest;
    if !verify_strict(&original.accounting_pubkey, &binding, &r.signature) {
        return Err(status::BAD_CERT);
    }
    let session = &r.session;
    let unchanged = Session {
        boot_sha256: original.boot_sha256,
        tls_spki_sha256: original.tls_spki_sha256,
        endpoint: original.endpoint,
        ..session.clone()
    };
    let session_sha256 = session.sha256();
    if session_sha256 != record.session_sha256
        || session.boot_sha256 != record.boot_sha256
        || unchanged != *original
        || session.tls_spki_sha256 == s.current_spki_sha256
    {
        return Err(status::MALFORMED);
    }
    s.current_generation = record.generation;
    s.current_binding_sha256 = binding;
    s.current_session_sha256 = session_sha256;
    s.current_spki_sha256 = session.tls_spki_sha256;
    out.event(
        REKEY,
        &[Address(me)],
        &[
            ("binding_sha256", EventValue::Data(binding.to_vec())),
            ("generation", EventValue::U64(record.generation)),
            ("session_sha256", EventValue::Data(session_sha256.to_vec())),
        ],
    );
    Ok(())
}

/// Extensions X7.1 `sandbox.authorize_order{delivery,order,signature}` from the committed
/// inference wallet of a covered ACTIVE order before its paid end: the CoveredOrder of this
/// network, lease, Terms, Delivery and wallet for a B4 `market.order`, signed by the original
/// Session accounting key, is committed once, emits `order_authorized{order_sha256}` and sends
/// `market.sandbox_referral` to its exact Book, whose reserve the caller attaches. An identical
/// committed authorization has no second effect, unless the AVM proved its notification refused
/// (G11): then only that original notification is sent again.
fn authorize(
    input: &MessageInput<'_>,
    s: &mut State,
    caller: Address,
    out: &mut Out,
) -> Result<()> {
    let raw =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    let a = AuthorizeOrder::from_canonical(raw).map_err(|_| status::MALFORMED)?;
    // Close prevents a new authorization but not the retry of a committed one before the end.
    if s.phase == PENDING || now(input) >= s.ends_at {
        return Err(status::CLOSED);
    }
    if a.delivery.sha256() != s.delivery_sha256 {
        return Err(status::MALFORMED);
    }
    let session = &a.delivery.manifest;
    let inference = session.inference.ok_or(status::UNAUTHORIZED)?;
    let buyer = sbc3::wallet(&s.network, &s.vector, &inference.buyer_wallet_pubkey)
        .map_err(|_| status::MALFORMED)?;
    if !s.covered || caller.0 != buyer {
        return Err(status::UNAUTHORIZED);
    }
    let me = addr(input.destination).0;
    let order = &a.order;
    if order.network != s.network
        || order.lease != me
        || order.terms_sha256 != s.terms_sha256
        || order.delivery_sha256 != s.delivery_sha256
        || order.buyer_wallet != buyer
        || order.method != method::MARKET_ORDER
    {
        return Err(status::MALFORMED);
    }
    let order_sha256 = order.sha256();
    if !verify_strict(&session.accounting_pubkey, &order_sha256, &a.signature) {
        return Err(status::BAD_CERT);
    }
    let entry = s.authorizations.iter().position(|e| e.0 == order_sha256);
    match entry {
        Some(i) if !s.authorizations[i].1 => return Ok(()),
        None if s.phase != ACTIVE => return Err(status::CLOSED),
        _ => {}
    }
    let mut context = Vec::with_capacity(32 + sbc3::VECTOR_LEN);
    context.extend_from_slice(&s.network);
    context.extend_from_slice(&s.vector);
    let referral = SandboxReferral {
        lease_owner: s.customer_pubkey,
        lease_nonce: s.nonce,
        lease_init_hash: s.init_hash,
        market_context_sha256: sha256(&context),
        buyer_wallet: buyer,
        authorization_id: order.authorization_id,
        purchase_sha256: order.purchase().sha256(),
        beneficiary: s.seller_wallet,
        ends_at: s.ends_at,
    };
    // G11: the handler names this entry, so its refusal is attributed to it alone.
    let i = entry.unwrap_or(s.authorizations.len());
    out.send_with_handler(
        Address(order.book),
        id(MARKET_SANDBOX_REFERRAL),
        Vec::new(),
        common::abi_bytes(&referral.to_canonical()),
        FUEL,
        referral_handler(i),
    );
    if entry.is_some() {
        // The proved-refused original notification only; the authorization stays committed once.
        s.authorizations[i].1 = false;
        return Ok(());
    }
    s.authorizations.push((order_sha256, false));
    out.event(
        ORDER_AUTHORIZED,
        &[Address(me)],
        &[("order_sha256", EventValue::Data(order_sha256.to_vec()))],
    );
    Ok(())
}

/// `sandbox.release_daughter{operator,order}`: once CLOSED, a fee-paying
/// caller has this order send `miner.order.release_daughter{order}` to the
/// operator's K1 order contract; PENDING and ACTIVE refuse.
fn release(input: &MessageInput<'_>, s: &State, out: &mut Out) -> Result<()> {
    let raw =
        tee_market_api::codec::body_bytes(input.message.body()).map_err(|_| status::MALFORMED)?;
    let r = SandboxReleaseDaughter::from_canonical(raw).map_err(|_| status::MALFORMED)?;
    if s.phase != CLOSED_PHASE {
        return Err(status::NOT_READY);
    }
    let to =
        sbc3::operator_order(&s.network, &s.vector, &r.operator).map_err(|_| status::MALFORMED)?;
    out.send_with_callback(
        Address(to),
        id(ORDER_RELEASE_DAUGHTER),
        Vec::new(),
        common::abi_bytes(&release_body(r.order)),
        FUEL,
    );
    out.event(
        RELEASE_REQUESTED,
        &[addr(input.destination)],
        &[
            ("operator", EventValue::Data(r.operator.to_vec())),
            ("order", EventValue::U64(r.order)),
        ],
    );
    Ok(())
}

/// The G11 handler of the referral notification of authorization entry `i`: `i + 1`, apart from
/// the method-id handlers of the Order's other messages.
pub fn referral_handler(i: usize) -> u64 {
    i as u64 + 1
}

/// The R5 JSON of `miner.order.release_daughter`: `order` a JSON integer.
pub fn release_body(order: u64) -> Vec<u8> {
    alloc::format!("{{\"order\":{order}}}").into_bytes()
}

/// Native outcomes of actual authorization and daughter-release notifications.
/// Ordinary payments request no callback and keep no receipt or retry state.
fn callback(input: &MessageInput<'_>) -> MessageOutput {
    let mut out = Out::new();
    let mut state = None;
    if let (CanonicalMessage::Internal(m), Caller::Internal(from)) = (input.message, input.caller) {
        let parsed = State::from_bytes(input.state);
        let authorization = parsed
            .as_ref()
            .is_some_and(|s| (1..=s.authorizations.len() as u64).contains(&m.method_id));
        if let Some(h) = m.callback.filter(|h| {
            h.status_code != 0 && (authorization || m.method_id == id(ORDER_RELEASE_DAUGHTER))
        }) {
            if let Some(mut s) = parsed {
                let entry = (1..=s.authorizations.len() as u64)
                    .contains(&m.method_id)
                    .then(|| m.method_id as usize - 1);
                if let Some(i) = entry {
                    s.authorizations[i].1 = true;
                    state = Some(s.to_bytes());
                }
            }
            out.event(
                CALL_FAILED,
                &[addr(input.destination)],
                &[
                    (
                        "cause_msg_hash",
                        EventValue::Data(h.cause_msg_hash.to_vec()),
                    ),
                    ("method", EventValue::U64(m.method_id)),
                    ("status", EventValue::U64(h.status_code.into())),
                    ("to", EventValue::Address(from)),
                ],
            );
        }
    }
    if let Some(state) = state {
        return respond(input, Ok(out.finish_raw(state)));
    }
    let update = match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    };
    out.finish_update(update)
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(SandboxOrder, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;

//! GOSH Sandbox, the seller program's side of independent open orders (GOSH Sandbox §§1-3, 5):
//! the authenticated discovery predicate of `tee.sandbox.order_created` and the local slot of
//! each verified order address that selects this seller, from its reservation to its actual
//! cleanup.
//!
//! The decision checkpoint is the finalized block of the verified created event: its proof and the
//! inbound deploy of the same transaction establish the selected code, the committed funded init
//! and its Terms. The order code emits the event only on a successful funded init (§2), and later
//! transitions arrive as the order's own verified `tee.sandbox.*` events (§5).
#![forbid(unsafe_code)]

use crate::WalletCall;
use sandbox_records::canon::{self, Reader};
use sandbox_records::sbc3::{self, order_address, Certificate, ORDER_SALT_PREFIX};
pub use sandbox_records::{
    Delivery, NetworkRelease, OrderInit, Record, SandboxConfigure, SandboxReleaseDaughter, Terms,
    A64,
};
use serde_json::json;
use serde_json::Value;
use std::collections::BTreeMap;
pub use tee_event_proof::{Event, EventField, Inbound};

/// GOSH Sandbox §2: the event of a funded operational init.
pub const ORDER_CREATED: &str = "tee.sandbox.order_created";
/// GOSH Sandbox §5, "Messages, events and access": the order's delivery and close events, named
/// with the existing `tee.sandbox.` prefix.
pub const LEASE_DELIVERED: &str = "tee.sandbox.lease_delivered";
pub const LEASE_CLOSED: &str = "tee.sandbox.lease_closed";
/// §5: the order's committed request of a module release.
pub const RELEASE_REQUESTED: &str = "tee.sandbox.release_requested";
/// Extensions X12: the order's committed transport replacement.
pub const REKEY: &str = "tee.sandbox.rekey";
/// §1, Interfaces §2: the seller's service event of its committed `sandbox.configure`.
pub const CONFIGURED: &str = "tee.sandbox.configured";
/// §5, M G11: the ordinary market wallet's event of a call its recipient refused.
pub const CALL_FAILED: &str = tee_market_api::event::CALL_FAILED;
/// §5 "Fee-paying caller supplies native reserve for cleanup": the SHELL the order debits for its
/// outbound `miner.order.release_daughter` and that message's callback, one cross-DApp route and
/// one callback fee, as the order contract computes it (`contracts/sandbox-order` `release`).
pub const RELEASE_RESERVE: u128 = tee_market_api::ROUTE + tee_market_api::CALLBACK_FEE;

/// S8.4: the configured storage funding of an ordering wallet or a CLOSED order
/// (`network::Inputs`): the SHELL attachment for each started interval of unpaid storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageFunding {
    pub attachment: u128,
    pub interval_s: u64,
}

/// Technical section 22.6: a daughter's provider operation ends within one hour.
pub const PROVIDER_RESPONSE_S: u64 = 3600;

/// The storage rent state in the account state that the network's node currently serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rent {
    /// The block time of the account's last storage phase, through which no new rent accrues.
    pub last_paid: u32,
    /// The rent that phase could not collect.
    pub due: u128,
    /// The canonical account bytes, which pay the rent.
    pub bytes: u32,
    /// The account is frozen: it accepts nothing until a message pays its whole debt.
    pub frozen: bool,
}

impl Rent {
    /// The unpaid storage time at `now_s`; `None` when the node states no time.
    pub fn unpaid_s(&self, now_s: u64) -> Option<u64> {
        (self.last_paid != 0).then(|| now_s.saturating_sub(self.last_paid.into()))
    }

    /// The storage rent that a message to the account at `at_s` pays first, which the balance of
    /// the same answer does not show: the network's price for each canonical account byte and
    /// second since the last storage phase, and the earlier debt (AVM SDK `runtime-limits.md`,
    /// "Storage rent").
    pub fn owed(&self, at_s: u64) -> Option<u128> {
        let config = avm_config::network_execution_config([0; 32]);
        u128::from(self.bytes)
            .checked_mul(self.unpaid_s(at_s)?.into())?
            .checked_mul(config.economics.storage_price_per_byte_second)?
            .checked_add(self.due)
    }

    /// S8.4: the storage funding of a message to the account at `now_s`: one attachment for each
    /// started interval of unpaid time, and the earlier debt. The account pays its rent before
    /// anything else, also out of the message's own SHELL.
    pub fn reserve(&self, now_s: u64, storage: &StorageFunding) -> Option<u128> {
        let intervals = 1 + u128::from(self.unpaid_s(now_s)? / storage.interval_s);
        let attachments = storage.attachment.checked_mul(intervals)?;
        attachments.checked_add(self.due)
    }
}

/// Why an order is not acted on; nothing is reserved or spent for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// Not the exact event name, class, kind, topic count or fields (§2, step 1).
    Syntax,
    /// The topics do not name the actual source or the pinned order package (§2, step 1).
    Source,
    /// The inbound message is not the committed deploy of the pinned order code (§2, step 2).
    Deploy,
    /// The committed OrderInit, its network/vector, customer or the event fields differ (§2,
    /// step 3).
    Terms,
    /// The seller's configuration does not take the order (§2, step 4).
    Config,
    /// No free local slot (§1).
    Capacity,
    /// This Miner already had a slot for the order, or it is delivered or closed (§2, step 4).
    Duplicate,
}

/// The cheap facts of a row, before any proof is fetched (§2, step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hint {
    pub order: A64,
    pub terms_sha256: [u8; 32],
    pub rent: u128,
}

/// An order whose created event, deploy and init are verified (§2, steps 1-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOrder {
    pub order: A64,
    pub terms: Terms,
    pub terms_sha256: [u8; 32],
    pub rent: u128,
    /// The salt nonce and the BLAKE3 init-data hash of the committed deploy (R2, §4).
    pub nonce: [u8; 32],
    pub init_hash: [u8; 32],
}

/// §2, step 3: at `delivery_s` the order's `balance` still covers its `rent`, the outgoing funding
/// of that payment (M G6), which its contract sends at the delivery, and the `storage` rent that
/// it owes by then. The delivery itself brings no SHELL.
pub fn funded(rent: u128, balance: u128, storage: &Rent, delivery_s: u64) -> bool {
    rent.checked_add(tee_market_api::PAYOUT_FEE)
        .and_then(|needed| needed.checked_add(storage.owed(delivery_s)?))
        .is_some_and(|needed| balance >= needed)
}

/// Open SDK view fields from the authenticated immutable deploy input.
pub(crate) fn open_created(event: &mut crate::Event, order: &VerifiedOrder) {
    if let Value::Object(data) = &mut event.data {
        data.insert(
            "seller_wallet".into(),
            json!(hex::encode(order.terms.seller_wallet)),
        );
        data.insert(
            "terms".into(),
            json!(hex::encode(order.terms.to_canonical())),
        );
    }
}

/// A Service funding transfer and a configuration share a destination. Read the actual
/// authenticated Wallet input to distinguish them without assigning an outbound message hash.
pub(crate) fn open_wallet_send(event: &mut crate::Event, body: &[u8]) -> Result<(), String> {
    use tee_market_api::codec::Decode as _;
    let send =
        tee_market_api::SendArgs::from_body(body).map_err(|_| "invalid Wallet send input")?;
    if event.data["to"] != hex::encode(send.to.0) {
        return Err("Wallet send input destination differs".into());
    }
    let configures = send.method == crate::method_id("sandbox.configure");
    event.data["sandbox_configure"] = json!(configures);
    if configures {
        if let Ok(body) = tee_market_api::codec::body_bytes(&send.body) {
            event.data["sandbox_config"] = json!(hex::encode(body));
        }
    }
    Ok(())
}

/// §2, step 1 on an `avm_events` row: the syntax and source checks that precede proof retrieval.
pub fn hint(row: &Value, release: &NetworkRelease) -> Result<Hint, Skip> {
    let event: Event = serde_json::from_value(row.clone()).map_err(|_| Skip::Syntax)?;
    checked(&event, release)
}

fn checked(event: &Event, release: &NetworkRelease) -> Result<Hint, Skip> {
    if event.event_name != ORDER_CREATED
        || event.event_class != crate::method_id(ORDER_CREATED).to_string()
        || event.kind != "EXTERNAL"
        || event.topics.len() != 2
        || event.fields.len() != 2
    {
        return Err(Skip::Syntax);
    }
    let dapp = hex32(&event.src_dapp_id).ok_or(Skip::Syntax)?;
    let account = hex32(&event.src_account).ok_or(Skip::Syntax)?;
    let mut order = [0; 64];
    order[..32].copy_from_slice(&dapp);
    order[32..].copy_from_slice(&account);
    // §2: the topic address is the actual full source; the originator's DApp id is its account id.
    if event.topics[0] != hex::encode(order)
        || dapp != account
        || event.topics[1] != hex::encode(release.order_package)
    {
        return Err(Skip::Source);
    }
    // The AVM emits the fields in ascending name order: `rent`, then `terms_sha256`.
    let (rent, terms) = (&event.fields[0], &event.fields[1]);
    let terms_sha256 = match (terms.name.as_str(), terms.kind.as_str(), &terms.value) {
        ("terms_sha256", "data", Some(value)) => hex32(value).ok_or(Skip::Syntax)?,
        _ => return Err(Skip::Syntax),
    };
    let rent = match (rent.name.as_str(), rent.kind.as_str(), &rent.value) {
        ("rent", "u128", Some(value)) => decimal(value).ok_or(Skip::Syntax)?,
        _ => return Err(Skip::Syntax),
    };
    Ok(Hint {
        order,
        terms_sha256,
        rent,
    })
}

/// §2, steps 1-3 on the proven event and the inbound message of its transaction
/// (`tee_event_proof::prove_event_message`): the committed external deploy of the pinned order code
/// at the recomputed originator address, its canonical OrderInit for the admitted network and
/// vector, the customer key and the event fields of that init.
pub fn verify(
    event: &Event,
    inbound: &Inbound,
    release: &NetworkRelease,
) -> Result<VerifiedOrder, Skip> {
    let hint = checked(event, release)?;
    let deploy = DeployBody::parse(&inbound.body).ok_or(Skip::Deploy)?;
    let destination = [inbound.destination.0, inbound.destination.1].concat();
    let nonce: Option<[u8; 32]> = deploy
        .salt
        .strip_prefix(ORDER_SALT_PREFIX)
        .and_then(|nonce| nonce.try_into().ok());
    let (Some(nonce), true, None, Some(signer)) =
        (nonce, inbound.deploy, inbound.source, inbound.signer)
    else {
        return Err(Skip::Deploy);
    };
    if destination != hint.order
        || signer != deploy.owner
        || deploy.selected != release.order_selected_code_id
        || deploy.package != release.order_package
        || deploy.code_hash != release.order_code_hash
        || deploy.descriptor_hash != release.order_descriptor_hash
        || deploy.code_len != 0
        || !deploy.ui_name.is_empty()
        || *blake3::hash(deploy.init).as_bytes() != deploy.init_hash
        || order_address(&deploy.package, &deploy.owner, &nonce, &deploy.init_hash) != hint.order
    {
        return Err(Skip::Deploy);
    }
    let init = OrderInit::from_canonical(deploy.init).map_err(|_| Skip::Terms)?;
    let terms = init.terms;
    if init.network != release.network
        || init.market_package_vector != release.market_package_vector
        || terms.customer_pubkey != deploy.owner
    {
        return Err(Skip::Terms);
    }
    let rent = terms.rent().map_err(|_| Skip::Terms)?;
    if terms.sha256() != hint.terms_sha256 || rent != hint.rent {
        return Err(Skip::Terms);
    }
    Ok(VerifiedOrder {
        order: hint.order,
        terms,
        terms_sha256: hint.terms_sha256,
        rent,
        nonce,
        init_hash: deploy.init_hash,
    })
}

/// An event of the exact emitter `order` with the ordinary full source address topic (§5, "Messages,
/// events and access") and exactly the fields `fields` (name, kind), listed in the ascending name
/// order in which the AVM emits them; their values. The class is not fixed for these events (§5:
/// only order_created fixes it), so it is not compared.
fn order_event<'a>(
    event: &'a Event,
    order: &A64,
    name: &str,
    fields: &[(&str, &str)],
) -> Option<Vec<&'a str>> {
    let source = [&event.src_dapp_id[..], &event.src_account[..]].concat();
    if event.event_name != name
        || source != hex::encode(order)
        || event.topics != [hex::encode(order)]
        || event.fields.len() != fields.len()
    {
        return None;
    }
    event
        .fields
        .iter()
        .zip(fields)
        .map(|(field, (name, kind))| {
            (field.name == *name && field.kind == *kind)
                .then_some(field.value.as_deref())
                .flatten()
        })
        .collect()
}

/// The committed facts of an order's `lease_delivered`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// The delivering seller wallet, the one the order's Terms select.
    pub seller_wallet: A64,
    /// H(Delivery).
    pub digest: [u8; 32],
    pub starts_at: u64,
    pub ends_at: u64,
    pub rent: u128,
}

/// §5: `lease_delivered{seller_wallet,data_sha256,starts_at,ends_at,rent}` of `order`.
pub fn lease_delivered(event: &Event, order: &A64) -> Option<Delivered> {
    let values = order_event(
        event,
        order,
        LEASE_DELIVERED,
        &[
            ("data_sha256", "data"),
            ("ends_at", "u64"),
            ("rent", "u128"),
            ("seller_wallet", "address"),
            ("starts_at", "u64"),
        ],
    )?;
    Some(Delivered {
        seller_wallet: address(values[3])?,
        digest: hex32(values[0])?,
        starts_at: values[4].parse().ok()?,
        ends_at: values[1].parse().ok()?,
        rent: values[2].parse().ok()?,
    })
}

/// An `address` field value, `<dapp>:<account>` in lowercase hex.
pub(crate) fn address(value: &str) -> Option<A64> {
    let (dapp, account) = value.split_once(':')?;
    let mut full = [0; 64];
    full[..32].copy_from_slice(&hex32(dapp)?);
    full[32..].copy_from_slice(&hex32(account)?);
    Some(full)
}

/// A recipient's refusal of a call of the ordinary market wallet (M G11), named by the call's
/// original W1 ingress nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallFailed {
    pub to: A64,
    pub nonce: u64,
    pub status: u64,
}

/// The `tee.registration` event of the seller wallet.
pub const REGISTRATION: &str = "tee.registration";

/// The exact W4 registration serialization, and the block id and block time in seconds of its
/// `tee.registration`, or of a later decision under it.
pub type Registered = ([u8; sbc3::REGISTRATION_LEN], ([u8; 32], u64));

/// Security Protocol S4, M C9.3: the exact W4 registration serialization of the seller wallet
/// `wallet`'s `tee.registration`: miner_pubkey, tls_spki_sha256, platform (u8), release_id,
/// issued_at and expires_at (u64le), 113 bytes.
pub fn registration(event: &Event, wallet: &A64) -> Option<Registered> {
    let source = [&event.src_dapp_id[..], &event.src_account[..]].concat();
    if event.event_name != REGISTRATION || source != hex::encode(wallet) {
        return None;
    }
    let value = |name: &str| {
        let field = event.fields.iter().find(|f| f.name == name)?;
        field.value.as_deref()
    };
    let bytes = |name: &str| hex::decode(value(name)?).ok();
    let number = |name: &str| value(name)?.parse::<u64>().ok();
    let platform = bytes("platform")?;
    let platform = [tee_market_api::platform::TDX, tee_market_api::platform::SNP]
        .into_iter()
        .find(|code| tee_market_api::platform::name(*code) == Some(&platform[..]))?;
    let mut out = [0; sbc3::REGISTRATION_LEN];
    out[..32].copy_from_slice(&<[u8; 32]>::try_from(bytes("miner_pubkey")?).ok()?);
    out[32..64].copy_from_slice(&<[u8; 32]>::try_from(bytes("tls_spki_sha256")?).ok()?);
    out[64] = platform;
    out[65..97].copy_from_slice(&<[u8; 32]>::try_from(bytes("release_id")?).ok()?);
    out[97..105].copy_from_slice(&number("issued_at")?.to_le_bytes());
    out[105..].copy_from_slice(&number("expires_at")?.to_le_bytes());
    let block = hex::decode(&event.block_id).ok()?.try_into().ok()?;
    Some((out, (block, event.time)))
}

/// §5, M G11: `tee.call.failed{to,nonce,status}` of the ordinary market wallet `wallet`. A
/// historical method-only refusal names no call; its outcome is unknown (M D3), so it is none.
pub fn call_failed(event: &Event, wallet: &A64) -> Option<CallFailed> {
    let values = order_event(
        event,
        wallet,
        CALL_FAILED,
        &[("nonce", "u64"), ("status", "u64"), ("to", "address")],
    )?;
    Some(CallFailed {
        to: address(values[2])?,
        nonce: values[0].parse().ok()?,
        status: values[1].parse().ok()?,
    })
}

/// §1, Security Protocol (ServiceInit): the configuration committed by the service `service`'s
/// `configured{enabled,min_price_per_minute,profile,slots}`.
pub fn configured(event: &Event, service: &A64) -> Option<SandboxConfigure> {
    let values = order_event(
        event,
        service,
        CONFIGURED,
        &[
            ("enabled", "u64"),
            ("min_price_per_minute", "u128"),
            ("profile", "data"),
            ("slots", "u64"),
        ],
    )?;
    Some(SandboxConfigure {
        enabled: match values[0] {
            "1" => true,
            "0" => false,
            _ => return None,
        },
        min_price_per_minute: values[1].parse().ok()?,
        profile: sandbox_records::Profile::from_canonical(&hex::decode(values[2]).ok()?).ok()?,
        slots: values[3].parse().ok()?,
    })
}

/// The committed facts of an order's `lease_closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    pub delivered: bool,
    pub closed_at: u64,
    pub refund: u128,
}

/// §5: `lease_closed{delivered,closed_at,refund}` of `order`.
pub fn lease_closed(event: &Event, order: &A64) -> Option<Closed> {
    let values = order_event(
        event,
        order,
        LEASE_CLOSED,
        &[
            ("closed_at", "u64"),
            ("delivered", "u64"),
            ("refund", "u128"),
        ],
    )?;
    Some(Closed {
        // Security Protocol S7: the event boolean is U64 0/1.
        delivered: match values[1] {
            "1" => true,
            "0" => false,
            _ => return None,
        },
        closed_at: values[0].parse().ok()?,
        refund: values[2].parse().ok()?,
    })
}

/// §5: `release_requested{operator,order}` of `order`: the committed request that the order sent
/// `miner.order.release_daughter` for that R2 order of that operator.
pub fn release_requested(event: &Event, order: &A64) -> Option<SandboxReleaseDaughter> {
    let values = order_event(
        event,
        order,
        RELEASE_REQUESTED,
        &[("operator", "data"), ("order", "u64")],
    )?;
    Some(SandboxReleaseDaughter {
        operator: hex32(values[0])?,
        order: u64::try_from(decimal(values[1])?).ok()?,
    })
}

/// Extensions X12: `tee.sandbox.rekey{binding_sha256,generation,session_sha256}` of `order`: the
/// committed generation and H(Rekey).
pub fn rekey(event: &Event, order: &A64) -> Option<(u64, [u8; 32])> {
    rekey_binding(event, order).map(|(generation, binding, _)| (generation, binding))
}

/// [`rekey`] with the committed H(Session) of the new binding.
pub fn rekey_binding(event: &Event, order: &A64) -> Option<(u64, [u8; 32], [u8; 32])> {
    let values = order_event(
        event,
        order,
        REKEY,
        &[
            ("binding_sha256", "data"),
            ("generation", "u64"),
            ("session_sha256", "data"),
        ],
    )?;
    Some((
        values[1].parse().ok()?,
        hex32(values[0])?,
        hex32(values[2])?,
    ))
}

/// §§3-4: the seller's own check of the prepared Delivery before asking for its signature: the
/// exact network, order, Terms and seller (the one the Terms select), the requested profile with
/// sufficient observed resources and exactly the requested features.
pub fn check_delivery(
    delivery: &Delivery,
    order: &VerifiedOrder,
    release: &NetworkRelease,
    seller_wallet: &A64,
) -> Result<(), Skip> {
    let session = &delivery.manifest;
    if session.network != release.network
        || session.lease != order.order
        || session.terms_sha256 != order.terms_sha256
        || session.seller_wallet != *seller_wallet
        || order.terms.seller_wallet != *seller_wallet
        || session.profile != order.terms.profile
        || !session.observed_resources.covers(&order.terms.profile)
        || session.inference.map(|i| i.inference_policy_sha256)
            != order.terms.inference_policy_sha256()
    {
        return Err(Skip::Terms);
    }
    Ok(())
}

/// Interfaces §4.1: `POST /v1/sandbox/sign` of `kind` for the order `destination`, subject "0".
fn sign_request(destination: &A64, kind: &str, data: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    data(w.key("data"));
    canon::hex(w.key("destination"), destination);
    canon::string(w.key("kind"), kind);
    canon::dec(w.key("subject"), 0u64);
    w.end();
    o
}

/// Interfaces §4.1, LEASE_DELIVERED: `data = {delivery}`.
/// Security Protocol S4: LEASE_DELIVERED with data {decision,order_init,lease_nonce,delivery,
/// evidence}.
pub fn sign_delivered_request(order: &A64, data: &sandbox_records::LeaseDelivered) -> Vec<u8> {
    sign_request(order, "LEASE_DELIVERED", |o| data.encode(o))
}

/// Interfaces §4.1, ASSIGNMENT: the verified typed facts of the co-signed Assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignmentData {
    pub allocation: [u8; 32],
    pub boot_sha256: [u8; 32],
    pub terms_sha256: [u8; 32],
    pub challenge: [u8; 32],
    /// The signed Assignment.parent_addresses (Interfaces §2).
    pub parent_addresses: Vec<String>,
    pub assignment_pubkey: [u8; 32],
    pub assignment_signature: [u8; 64],
}

pub fn sign_assignment_request(order: &A64, data: &AssignmentData) -> Vec<u8> {
    sign_request(order, "ASSIGNMENT", |o| {
        let mut w = canon::obj(o);
        canon::hex(w.key("allocation"), &data.allocation);
        canon::hex(w.key("assignment_pubkey"), &data.assignment_pubkey);
        canon::hex(w.key("assignment_signature"), &data.assignment_signature);
        canon::hex(w.key("boot_sha256"), &data.boot_sha256);
        canon::hex(w.key("challenge"), &data.challenge);
        canon::array(w.key("parent_addresses"), &data.parent_addresses, |o, a| {
            canon::string(o, a)
        });
        canon::hex(w.key("terms_sha256"), &data.terms_sha256);
        w.end();
    })
}

/// Security Protocol S4 REKEY_AUTHORIZE: data {authorization,boot,certificate,delivery,session},
/// with the original committed W4 carrier `certificate` (registration || subject || SBC3).
pub fn sign_rekey_request(
    order: &A64,
    authorization: &sandbox_records::RekeyAuthorization,
    boot: &sandbox_records::AttestationOpening<sandbox_records::Boot>,
    certificate: &[u8; sbc3::CARRIER_LEN],
    delivery: &Delivery,
    session: &sandbox_records::AttestationOpening<sandbox_records::Session>,
) -> Vec<u8> {
    sign_request(order, "REKEY_AUTHORIZE", |o| {
        let mut w = canon::obj(o);
        authorization.encode(w.key("authorization"));
        boot.encode(w.key("boot"));
        canon::hex(w.key("certificate"), certificate);
        delivery.encode(w.key("delivery"));
        session.encode(w.key("session"));
        w.end();
    })
}

/// Security Protocol S4 REKEY_START: data {certificate,delivery,start}, with the original
/// committed W4 carrier `certificate` (registration || subject || SBC3).
pub fn sign_start_request(
    order: &A64,
    start: &sandbox_records::RekeyStart,
    certificate: &[u8; sbc3::CARRIER_LEN],
    delivery: &Delivery,
) -> Vec<u8> {
    sign_request(order, "REKEY_START", |o| {
        let mut w = canon::obj(o);
        canon::hex(w.key("certificate"), certificate);
        delivery.encode(w.key("delivery"));
        start.encode(w.key("start"));
        w.end();
    })
}

/// What the LEASE_DELIVERED certificate must bind (GOSH Sandbox §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected {
    pub network: [u8; 32],
    pub order: A64,
    pub seller_wallet: A64,
    pub seller_pubkey: [u8; 32],
    pub digest: [u8; 32],
}

/// The exact one-member canonical response `{name: X<N>}`.
fn one_member<const N: usize>(response: &[u8], name: &str) -> Option<[u8; N]> {
    let mut r = Reader::new(response).ok()?;
    let mut o = r.obj().ok()?;
    let value = o.key(name).ok()?.hex::<N>().ok()?;
    o.end().ok()?;
    r.finish().ok()?;
    Some(value)
}

/// Interfaces §4.1: `{certificate:X187}`, accepted only as SBC3 kind 1 with the derived scope,
/// subject zero, H(Delivery) and the seller wallet key as aux.
pub fn signed_certificate(response: &[u8], expected: &Expected) -> Option<[u8; sbc3::CERT_LEN]> {
    let bytes = one_member::<{ sbc3::CERT_LEN }>(response, "certificate")?;
    let preimage = Certificate::parse(&bytes).ok()?.preimage;
    (preimage.kind == sbc3::LEASE_DELIVERED
        && preimage.scope
            == sbc3::scope(&expected.network, &expected.order, &expected.seller_wallet)
        && preimage.digest == expected.digest
        && preimage.aux == expected.seller_pubkey)
        .then_some(bytes)
}

/// Interfaces §4.1: `{signature:Sig}` of ASSIGNMENT.
pub fn signed_assignment(response: &[u8]) -> Option<[u8; 64]> {
    one_member::<64>(response, "signature")
}

/// GOSH Sandbox §4, M C9.3: the W4 `stream.invoice` delivery to `order`: zero registration bytes
/// that W4 stamps, `n` zero, the SBC3 certificate and the u32le-prefixed Delivery opening.
pub fn invoice_call(
    order: &A64,
    certificate: &[u8; sbc3::CERT_LEN],
    delivery: &[u8],
) -> WalletCall {
    let carrier = sbc3::Carrier {
        registration: sbc3::Registration([0; sbc3::REGISTRATION_LEN]),
        certificate: *certificate,
        delivery: Some(delivery),
    };
    call(order, "sandbox.invoice", &carrier.encode())
}

/// GOSH Sandbox §4: the seller's own service, the K1 address of its ServiceInit under the
/// release's service package.
pub fn service_address(release: &NetworkRelease, seller_pubkey: &[u8; 32]) -> Result<A64, Skip> {
    sbc3::ServiceInit {
        network: release.network,
        vector: release.market_package_vector,
        seller_key: *seller_pubkey,
        order_package: release.order_package,
        sponsor: release.sponsor,
    }
    .address(&release.service_package)
    .map_err(|_| Skip::Config)
}

/// GOSH Sandbox §5 "Messages, events and access": `sandbox.configure` to the seller's own service.
pub fn configure_call(
    release: &NetworkRelease,
    seller_pubkey: &[u8; 32],
    config: &SandboxConfigure,
) -> Result<WalletCall, Skip> {
    let service = service_address(release, seller_pubkey)?;
    Ok(call(&service, "sandbox.configure", &config.to_canonical()))
}

/// GOSH Sandbox §5: `sandbox.release_daughter{operator,order}` to the exact open order, with the
/// reserve the order debits for the release (§5 "Fee-paying caller").
/// The closed order has paid everything out, so the call also brings its storage funding
/// `storage` (`Rent::reserve`); the rest stays at the order, where only the customer can take it
/// (`sandbox.sweep`).
pub fn release_call(order: &A64, release: &SandboxReleaseDaughter, storage: u128) -> WalletCall {
    WalletCall {
        value: RELEASE_RESERVE.saturating_add(storage),
        ..call(order, "sandbox.release_daughter", &release.to_canonical())
    }
}

/// Extensions X12: `sandbox.rekey{delivery,record,signature,session}` to the order.
pub fn rekey_call(order: &A64, rekey: &sandbox_records::SandboxRekey) -> WalletCall {
    call(order, "sandbox.rekey", &rekey.to_canonical())
}

/// §5 "Messages, events and access": `sandbox.close{}` to the order.
pub fn close_call(order: &A64) -> WalletCall {
    WalletCall {
        to: *order,
        method: "sandbox.close".into(),
        body: json!({}),
        value: 0,
    }
}

fn call(to: &A64, method: &str, fields: &[u8]) -> WalletCall {
    WalletCall {
        to: *to,
        method: method.into(),
        body: json!({ "bytes": hex::encode(fields) }),
        value: 0,
    }
}

/// The module purchase of one daughter (GOSH Sandbox §3, M C15.7): the module operator's
/// account id, the checked next R2 order number, the current hosting entry and the serving module
/// release, as the parent verified them before paying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    pub operator: [u8; 32],
    pub order: u64,
    pub provider: u16,
    pub provider_name: String,
    /// X3: the profile digest of the entry, frozen in the signed DaughterOrder.
    pub hosting_profile_sha256: [u8; 32],
    pub tenant_sha256: [u8; 32],
    pub release_id: [u8; 32],
    pub module_release_id: [u8; 32],
    pub module_generation: u64,
    pub price: u128,
}

/// M C15.7: the purchase of a daughter of `release_id` from the module operator `operator` at
/// the hosting entry `provider`, from the authenticated R7 facts of its order contract
/// ([`crate::daughter_chain::serving`]): the latest admitted serving pair, the checked next order
/// number and the current entry's name, price and X3 profile digest; an entry without a profile
/// takes no daughter order. `tenant_sha256` is the digest of the provider tenant under the pinned
/// plugin (GOSH Sandbox §4).
pub fn purchase(
    serving: &crate::daughter_chain::Serving,
    operator: [u8; 32],
    release_id: [u8; 32],
    provider: u16,
    tenant_sha256: [u8; 32],
) -> Option<Purchase> {
    let entry = serving.hosting.iter().find(|h| h.number == provider)?;
    let profile = entry.profile_sha256.as_deref()?;
    if profile.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let hosting_profile_sha256: [u8; 32] = hex::decode(profile).ok()?.try_into().ok()?;
    // X3/R7: R7 installed exactly this profile and provider name for the current serving pair.
    let association = (
        hosting_profile_sha256,
        entry.name.clone(),
        serving.module_release_id,
        serving.module_generation,
    );
    if !serving.associations.contains(&association) {
        return None;
    }
    Some(Purchase {
        operator,
        order: serving.next_order,
        provider,
        provider_name: entry.name.clone(),
        hosting_profile_sha256,
        tenant_sha256,
        release_id,
        module_release_id: serving.module_release_id,
        module_generation: serving.module_generation,
        price: entry.price,
    })
}

/// GOSH Sandbox §§3-4, M C15.7: the DaughterOrder for `order` and the ordering wallet's R2 call
/// `miner.order.order` with the price attached, its body in the native R5 encodings and the seller
/// key's strict signature over H(DaughterOrder) as `authorization`. The dedicated ordering wallet
/// differs from the seller wallet (§3).
pub fn daughter_order(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    purchase: &Purchase,
    seller: &ed25519_dalek::SigningKey,
    ordering_pubkey: &[u8; 32],
) -> Result<(sandbox_records::DaughterOrder, WalletCall), Skip> {
    let seller_pubkey = seller.verifying_key().to_bytes();
    let service = service_address(release, &seller_pubkey)?;
    let (network, vector) = (&release.network, &release.market_package_vector);
    let ordering_wallet =
        sbc3::wallet(network, vector, ordering_pubkey).map_err(|_| Skip::Config)?;
    let seller_wallet = sbc3::wallet(network, vector, &seller_pubkey).map_err(|_| Skip::Config)?;
    if ordering_wallet == seller_wallet {
        return Err(Skip::Config);
    }
    let order_contract =
        sbc3::operator_order(network, vector, &purchase.operator).map_err(|_| Skip::Config)?;
    let record = sandbox_records::DaughterOrder {
        network: *network,
        order_contract,
        order: purchase.order,
        service,
        lease: order.order,
        lease_owner: order.terms.customer_pubkey,
        lease_nonce: order.nonce,
        lease_init_hash: order.init_hash,
        ordering_wallet,
        provider: purchase.provider,
        provider_name: purchase.provider_name.clone(),
        hosting_profile_sha256: purchase.hosting_profile_sha256,
        tenant_sha256: purchase.tenant_sha256,
        release_id: purchase.release_id,
        module_release_id: purchase.module_release_id,
        module_generation: purchase.module_generation,
        price: purchase.price,
    };
    use ed25519_dalek::Signer;
    let authorization = seller.sign(&sandbox_records::crypto::sha256(&record.to_canonical()));
    let binding: serde_json::Value =
        serde_json::from_slice(&release.service_binding().to_canonical())
            .map_err(|_| Skip::Config)?;
    let body = json!({
        "provider": purchase.provider,
        "provider_name": purchase.provider_name,
        "hosting_profile_sha256": hex::encode(purchase.hosting_profile_sha256),
        "tenant_sha256": hex::encode(purchase.tenant_sha256),
        "release_id": hex::encode(purchase.release_id),
        "service": hex::encode(record.service),
        "lease": hex::encode(order.order),
        "lease_owner": hex::encode(order.terms.customer_pubkey),
        "lease_nonce": hex::encode(order.nonce),
        "lease_init_hash": hex::encode(order.init_hash),
        "seller_pubkey": hex::encode(seller_pubkey),
        "ordering_pubkey": hex::encode(ordering_pubkey),
        "module_release_id": hex::encode(purchase.module_release_id),
        "module_generation": purchase.module_generation,
        "service_binding": binding,
        "authorization": hex::encode(authorization.to_bytes()),
    });
    let call = WalletCall {
        to: order_contract,
        method: "miner.order.order".into(),
        body,
        value: purchase.price,
    };
    Ok((record, call))
}

/// The `selected_code_id` and `code_hash` of a deploy input `body` (an `AvmDeployBody`).
pub(crate) fn deployed_code(body: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    DeployBody::parse(body).map(|d| (d.selected, d.code_hash))
}

/// K1: the package and exact Init bytes of a committed child deploy with this owner and salt.
#[cfg(feature = "test-certificates")]
pub(crate) fn child_init(
    body: &[u8],
    owner: &[u8; 32],
    salt: &[u8],
) -> Option<([u8; 32], Vec<u8>)> {
    let deploy = DeployBody::parse(body)?;
    (deploy.ui_name.is_empty()
        && deploy.owner == *owner
        && deploy.salt == salt
        && *blake3::hash(deploy.init).as_bytes() == deploy.init_hash)
        .then(|| (deploy.package, deploy.init.to_vec()))
}

/// The fields of an `AvmDeployBody` that the predicate reads (acki-nacki bce992d7
/// `specs/avm-vm/avm-contracts.md`, Deploy Body Binary Layout: a 288-byte header, then ui_name,
/// salt, init_data, code, descriptor, ABI, deploy metadata and the optional owner signature).
struct DeployBody<'a> {
    selected: [u8; 32],
    package: [u8; 32],
    code_hash: [u8; 32],
    descriptor_hash: [u8; 32],
    owner: [u8; 32],
    init_hash: [u8; 32],
    code_len: usize,
    ui_name: &'a [u8],
    salt: &'a [u8],
    init: &'a [u8],
}

impl<'a> DeployBody<'a> {
    const HEADER: usize = 288;

    fn parse(body: &'a [u8]) -> Option<Self> {
        let header = body.get(..Self::HEADER)?;
        if header[..4] != *b"ACDP" {
            return None;
        }
        let at = |offset: usize| -> [u8; 32] {
            header[offset..offset + 32].try_into().unwrap_or([0; 32])
        };
        let u16_at =
            |offset: usize| usize::from(u16::from_le_bytes([header[offset], header[offset + 1]]));
        let u32_at = |offset: usize| {
            usize::try_from(u32::from_le_bytes(
                header[offset..offset + 4].try_into().unwrap_or([0; 4]),
            ))
            .ok()
        };
        let flags = u16_at(4);
        let (ui_name_len, salt_len) = (u16_at(264), u16_at(266));
        let (init_len, code_len) = (u32_at(268)?, u32_at(272)?);
        let (descriptor_len, abi_len) = (u32_at(276)?, u32_at(280)?);
        let meta_len = u16_at(284);
        let signature_len = if flags & (1 << 5) != 0 { 64 } else { 0 };
        let total = [
            ui_name_len,
            salt_len,
            init_len,
            code_len,
            descriptor_len,
            abi_len,
            meta_len,
            signature_len,
        ]
        .iter()
        .try_fold(Self::HEADER, |sum, len| sum.checked_add(*len))?;
        if total != body.len() {
            return None;
        }
        let ui_name = &body[Self::HEADER..][..ui_name_len];
        let salt = &body[Self::HEADER + ui_name_len..][..salt_len];
        let init = &body[Self::HEADER + ui_name_len + salt_len..][..init_len];
        Some(DeployBody {
            selected: at(8),
            package: at(40),
            code_hash: at(72),
            descriptor_hash: at(104),
            owner: at(136),
            init_hash: at(168),
            code_len,
            ui_name,
            salt,
            init,
        })
    }
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

/// An unsigned decimal without a leading zero, as the Block Manager writes a `u128` field.
fn decimal(text: &str) -> Option<u128> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// The stage of a local slot (§§1, 3, 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Its slot is reserved; placement, assignment and delivery may proceed while the order is
    /// pending.
    Provisioning,
    /// This seller's delivery is committed: the daughter serves the paid interval until close.
    Active,
    /// The order closed: stop and clean up with its own hosting authority.
    Cleanup,
    /// Cleaned up, or never provisioned by this Miner before a terminal event: no new slot.
    Done,
}

/// What a terminal order event asks of a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Cleanup,
}

/// The outcome of a paid call (a module order R2 or the delivery invoice W4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    /// Proved refused before any effect (P19, GOSH Sandbox §3).
    Refused,
    /// Unknown: never authorizes another payment (§§2-3, EP-02).
    Unknown,
}

/// Test builds: how long an undelivered order holds its slot, the `MACHINE_INTERVAL` after which
/// the deployment module moves its one shared server on to the next order.
#[cfg(feature = "test-certificates")]
const SLOT_INTERVAL_S: u64 = 30 * 60;

/// The local slots of this Miner by verified full order address (§1).
#[derive(Default)]
pub struct Slots {
    config: Option<SandboxConfigure>,
    orders: BTreeMap<A64, Stage>,
    /// Test builds: the time of this pass and of each order's reservation, in seconds.
    #[cfg(feature = "test-certificates")]
    pub(crate) now: u64,
    #[cfg(feature = "test-certificates")]
    pub(crate) reserved: BTreeMap<A64, u64>,
}

impl Slots {
    /// `sandbox.configure` as the seller configured it.
    pub fn configure(&mut self, config: SandboxConfigure) {
        self.config = Some(config);
    }

    /// The slots held: provisioning and active daughters and unresolved cleanup.
    pub fn used(&self) -> u64 {
        self.orders
            .values()
            .filter(|stage| **stage != Stage::Done)
            .count() as u64
    }

    /// The held slots that count against the configured limit. Test builds: only those still
    /// provisioned and reserved less than `SLOT_INTERVAL_S` ago, because the deployment module
    /// moves its one shared server on to the next order during the paid interval
    /// (`deploy/nitro/README.md`), may never confirm the cleanup of a closed one and may never
    /// deliver an open one; that next order must reach the module.
    #[cfg(feature = "test-certificates")]
    fn taken(&self) -> u64 {
        let held = |(order, stage): &(&A64, &Stage)| {
            let at = self.reserved.get(*order).unwrap_or(&self.now);
            **stage == Stage::Provisioning && self.now.saturating_sub(*at) < SLOT_INTERVAL_S
        };
        self.orders.iter().filter(held).count() as u64
    }
    #[cfg(not(feature = "test-certificates"))]
    fn taken(&self) -> u64 {
        self.used()
    }

    pub fn stage(&self, order: &A64) -> Option<Stage> {
        self.orders.get(order).copied()
    }

    /// §2, step 4 on a verified order: the configured price, profile and enable switch, local
    /// capacity and per-order deduplication; reserves the slot before any provisioning.
    pub fn consider(&mut self, order: &VerifiedOrder) -> Result<(), Skip> {
        let config = self
            .config
            .filter(|_| self.admits(order))
            .ok_or(Skip::Config)?;
        if self.orders.contains_key(&order.order) {
            return Err(Skip::Duplicate);
        }
        if self.taken() >= config.slots {
            return Err(Skip::Capacity);
        }
        self.orders.insert(order.order, Stage::Provisioning);
        #[cfg(feature = "test-certificates")]
        self.reserved.insert(order.order, self.now);
        Ok(())
    }

    /// The current configuration enables Sandbox selling and takes the order's profile and price.
    fn admits(&self, order: &VerifiedOrder) -> bool {
        self.config.is_some_and(|config| {
            config.enabled
                && order.terms.profile == config.profile
                && order.terms.price_per_minute >= config.min_price_per_minute
        })
    }

    /// §1 "Disable stops new provisioning": before the first spending, a reservation that the
    /// current configuration no longer admits is released; the order may be considered again.
    pub fn still_admitted(&mut self, order: &VerifiedOrder) -> bool {
        if !self.may_spend(&order.order) {
            return false;
        }
        let admitted = self.admits(order)
            && self
                .config
                .is_some_and(|config| self.taken() <= config.slots);
        if !admitted {
            self.orders.remove(&order.order);
        }
        admitted
    }

    /// §2: a reservation whose order cannot be served now is released before any spending; the
    /// order may be considered again.
    pub fn release(&mut self, order: &A64) {
        self.orders.remove(order);
    }

    /// The order's verified `lease_delivered`, which only this seller's delivery produces.
    pub fn delivered(&mut self, order: &A64) {
        match self.orders.get(order).copied() {
            Some(Stage::Provisioning) => {
                self.orders.insert(*order, Stage::Active);
            }
            Some(_) => {}
            None => {
                self.orders.insert(*order, Stage::Done);
            }
        }
    }

    /// The order's verified `lease_closed`, or its paid end when it can run no close.
    pub fn closed(&mut self, order: &A64) -> Option<Stop> {
        match self.orders.get(order).copied() {
            Some(Stage::Provisioning | Stage::Active) => {
                self.orders.insert(*order, Stage::Cleanup);
                Some(Stop::Cleanup)
            }
            Some(_) => None,
            None => {
                self.orders.insert(*order, Stage::Done);
                None
            }
        }
    }

    /// Actual cleanup completed: the slot is free; the order never gets another slot.
    pub fn cleaned(&mut self, order: &A64) {
        if let Some(stage) = self.orders.get_mut(order) {
            *stage = Stage::Done;
        }
    }

    /// §1: a slot reconstructed on restart from verified chain and hosting state.
    pub fn restore(&mut self, order: A64, stage: Stage) {
        self.orders.insert(order, stage);
    }

    /// §2, step 4: spending on the hosting route or signing delivery only while still pending.
    pub fn may_spend(&self, order: &A64) -> bool {
        self.orders.get(order) == Some(&Stage::Provisioning)
    }

    /// §3, P19: a paid call is repeated only after its proven refusal, while still pending.
    pub fn may_retry(&self, order: &A64, outcome: Outcome) -> bool {
        outcome == Outcome::Refused && self.may_spend(order)
    }
}

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;

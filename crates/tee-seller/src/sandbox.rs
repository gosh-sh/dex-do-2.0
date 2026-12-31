//! GOSH Sandbox, the seller program's side of independent open orders (GOSH Sandbox §§1-3, 5):
//! the authenticated discovery predicate of `tee.sandbox.order_created` and the local slot of
//! each verified order address that selects this seller, from its reservation to its actual
//! cleanup.
//!
//! The decision checkpoint is the finalized block of the verified created event: its parts and the
//! account's `avm.account.init`, which only the VM emits, establish the selected code, the committed
//! funded init and its Terms. The order code emits the event only on a successful funded init (§2), and later
//! transitions arrive as the order's own verified `tee.sandbox.*` events (§5).
#![forbid(unsafe_code)]

pub use crate::avm_events::{Event, EventField};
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
/// outbound `miner.order.release_daughter` and that message's callback, as the order contract
/// computes it (`contracts/sandbox-order` `release`).
pub const RELEASE_RESERVE: u128 = tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUNDING;

/// S8.4: fixed deployment funding. The interval field is retained for input compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageFunding {
    pub attachment: u128,
    pub interval_s: u64,
}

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
        let intervals = 1 + u128::from(self.unpaid_s(now_s)?.checked_div(storage.interval_s)?);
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
    /// The account's Init is not the deploy of the pinned order code (§2, step 2).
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

/// The cheap facts of a row, before the order's own events are read (§2, step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hint {
    pub order: A64,
    pub terms_sha256: [u8; 32],
    pub rent: u128,
}

/// An order whose created event and init are verified (§2, steps 1-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOrder {
    pub payer: A64,
    pub funding_wallet: sandbox_records::LeaseFundingWallet,
    pub order: A64,
    pub terms: Terms,
    pub terms_sha256: [u8; 32],
    pub rent: u128,
    /// The salt nonce and the BLAKE3 init-data hash of the committed deploy (R2, §4).
    pub nonce: [u8; 32],
    pub init_hash: [u8; 32],
}

/// Verify the release's selection inside its fixed order package.
pub fn order_selection(release: &NetworkRelease) -> [u8; 32] {
    tee_market_api::k1::selected_code(
        &release.order_package,
        &release.order_code_hash,
        &release.order_descriptor_hash,
    )
    .selected_code_id
}

/// §2, "the complete native deploy-body/event size bounds": the network takes the order's deploy.
/// It names committed code, so its body is the header, the `salt` and the `init` bytes (AVM SDK
/// `runtime-limits.md`, `max_body_size`).
pub fn deploy_fits(salt: &[u8], init: &[u8]) -> bool {
    let limits = avm_config::network_execution_config([0; 32]).limits;
    DEPLOY_HEADER + salt.len() + init.len() <= limits.max_body_size as usize
}

/// The header of an AVM deploy body (`avm-contracts.md`, Deploy Body Binary Layout).
const DEPLOY_HEADER: usize = 288;

/// §2: the least native fees with which an order can be created and delivered. The network takes
/// the fixed fees and the whole FUEL reserve of the external deploy out of the
/// address before the order's Init reads its balance (AVM SDK `fuel-and-fees.md`), and the close
/// needs what `held` requires.
pub fn order_fees() -> u128 {
    tee_market_api::DEPLOY_COST + CLOSE_FEES
}

/// M G6: the outgoing funding of both payments of a close, the seller's and the customer's.
const CLOSE_FEES: u128 = 2 * tee_market_api::PAYOUT_FEE;

/// The canonical bytes of an order's account with its Terms and one authorization.
const ORDER_BYTES: u128 = 979;

/// What an order holds from its delivery to its close: its `rent` and the outgoing funding of both
/// payments.
pub fn held(rent: u128) -> Option<u128> {
    rent.checked_add(CLOSE_FEES)
}

/// §2: the storage rent of an order for its `seconds`, which the customer funds with the rent.
pub fn term_storage(seconds: u64) -> Option<u128> {
    let price = avm_config::network_execution_config([0; 32]).economics;
    let price = price.storage_price_per_byte_second;
    ORDER_BYTES
        .checked_mul(price)?
        .checked_mul(u128::from(seconds))
}

/// §2, step 3: what the delivery needs in the order after its storage debt: the rent and the
/// routes of the two payments of its end.
pub fn funded(rent: u128, balance: u128, storage: &Rent, now_s: u64) -> bool {
    if storage.frozen {
        return false;
    }
    held(rent)
        .and_then(|needed| needed.checked_add(storage.owed(now_s)?))
        .is_some_and(|needed| balance >= needed)
}

/// Open SDK view fields from the verified order.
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

/// W1: `body_sha256` of the seller Wallet's `tee.wallet.sent` that carries `config` to its service:
/// the SHA-256 of the signed `body` argument, one ABI `bytes` value.
pub fn configure_sha256(config: &SandboxConfigure) -> [u8; 32] {
    let config = config.to_canonical();
    let length = u32::try_from(config.len()).unwrap_or(u32::MAX);
    sandbox_records::crypto::sha256(&[&length.to_le_bytes()[..], &config].concat())
}

/// A service funding transfer and a configuration share a destination: the `body_sha256` of a
/// `tee.wallet.sent` whose method is `sandbox.configure`.
pub fn configure_sent(data: &Value) -> Option<[u8; 32]> {
    if data["method"].as_u64() != Some(crate::method_id("sandbox.configure")) {
        return None;
    }
    hex32(data["body_sha256"].as_str()?)
}

/// §2, step 1 on an `avm_events` row: the syntax and source checks that precede the read of the order.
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

/// §2, steps 1-3 on the order's own `events`: its created event with its Terms and the
/// `avm.account.init` that the VM emits at the deploy of the pinned order package at the recomputed
/// originator address, whose `init_data_hash` is the BLAKE3 of the canonical OrderInit for the
/// admitted network and vector, the customer key and these Terms.
pub const ORDER_FUNDED: &str = "tee.sandbox.order_funded";

pub fn funded_address(event: &Event) -> Option<A64> {
    let order = hex::decode(event.topics.first()?).ok()?.try_into().ok()?;
    order_event(
        event,
        &order,
        ORDER_FUNDED,
        &[("payer", "address"), ("rent", "u128")],
    )?;
    Some(order)
}

pub fn funding_payer(event: &Event) -> Option<A64> {
    funded_address(event)?;
    address(event.field("payer", "address")?)
}

pub fn verify(events: &[Event], release: &NetworkRelease) -> Result<VerifiedOrder, Skip> {
    let payer = events.iter().find_map(funding_payer).ok_or(Skip::Terms)?;
    let proof = events
        .iter()
        .find_map(|e| crate::daughter_chain::authority_event(release, &payer, e))
        .ok_or(Skip::Terms)?;
    let funding_wallet = sandbox_records::LeaseFundingWallet {
        owner: proof.owner.0,
        deployment_nonce: proof.deployment_nonce,
        migrate_boosts: proof.migrate_boosts,
        wallet_id: proof.wallet_id,
    };
    let order = verify_init(events, release, &funding_wallet)?;
    if !events.iter().any(|e| principal_funded(&order, e)) {
        return Err(Skip::Terms);
    }
    Ok(order)
}

pub fn principal_funded(order: &VerifiedOrder, event: &Event) -> bool {
    funded_address(event) == Some(order.order)
        && event.field("rent", "u128").and_then(decimal) == Some(order.rent)
        && funding_payer(event).is_some_and(|payer| payer == order.payer)
}

pub fn verify_init(
    events: &[Event],
    release: &NetworkRelease,
    funding_wallet: &sandbox_records::LeaseFundingWallet,
) -> Result<VerifiedOrder, Skip> {
    let named = |name: &str| events.iter().find(|event| event.event_name == name);
    let event = named(ORDER_CREATED).ok_or(Skip::Syntax)?;
    let hint = checked(event, release)?;
    let deploy = named(crate::daughter_chain::ACCOUNT_INIT).ok_or(Skip::Deploy)?;
    let source = [&deploy.src_dapp_id[..], &deploy.src_account[..]].concat();
    let field = |name| hex::decode(deploy.field(name, "data")?).ok();
    let hash = |name| <[u8; 32]>::try_from(field(name)?).ok();
    let salt = field("salt").ok_or(Skip::Deploy)?;
    let nonce = salt.strip_prefix(ORDER_SALT_PREFIX);
    let nonce: Option<[u8; 32]> = nonce.and_then(|nonce| nonce.try_into().ok());
    let (Some(nonce), Some(owner), Some(init_hash)) =
        (nonce, hash("owner"), hash("init_data_hash"))
    else {
        return Err(Skip::Deploy);
    };
    if source != hex::encode(hint.order)
        || deploy.kind != "EXTERNAL"
        || hash("selected_code") != Some(release.order_selected_code_id)
        || hash("package") != Some(release.order_package)
        || order_address(&release.order_package, &owner, &nonce, &init_hash) != hint.order
    {
        return Err(Skip::Deploy);
    }
    let bytes = event.joined("tee.sandbox.order_init").ok_or(Skip::Terms)?;
    let init = sandbox_records::OrderInitV2::from_canonical(&bytes).map_err(|_| Skip::Terms)?;
    let payer = funding_wallet
        .address(&init.order)
        .map_err(|_| Skip::Terms)?;
    if *blake3::hash(&bytes).as_bytes() != init_hash
        || init.funding_wallet != *funding_wallet
        || init.order.network != release.network
        || init.order.market_package_vector != release.market_package_vector
        || init.order.terms.customer_pubkey != owner
    {
        return Err(Skip::Terms);
    }
    let terms = init.order.terms;
    let rent = terms.rent().map_err(|_| Skip::Terms)?;
    if terms.sha256() != hint.terms_sha256 || rent != hint.rent {
        return Err(Skip::Terms);
    }
    Ok(VerifiedOrder {
        payer,
        funding_wallet: funding_wallet.clone(),
        order: hint.order,
        terms,
        terms_sha256: hint.terms_sha256,
        rent,
        nonce,
        init_hash,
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
pub const REGISTRATION: &str = "tee.registration_v2";

/// The exact W4 registration serialization, and the block id and block time in seconds of its
/// `tee.registration`, or of a later decision under it.
pub type Registered = ([u8; sbc3::REGISTRATION_LEN], ([u8; 32], u64));

/// Security Protocol S4, M C9.3: the exact W4 registration serialization of the seller wallet
/// `wallet`'s `tee.registration_v2`: miner_pubkey, tls_spki_sha256, platform (u8), release_id,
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

/// §5, M G11: `tee.call.failed{to,nonce,status}` of the ordinary market wallet `wallet`. The nonce identifies the original call.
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
/// `configured{enabled,min_price_per_second,profile,slots}`.
pub fn configured(event: &Event, service: &A64) -> Option<SandboxConfigure> {
    let values = order_event(
        event,
        service,
        CONFIGURED,
        &[
            ("enabled", "u64"),
            ("min_price_per_second", "u128"),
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
        min_price_per_second: values[1].parse().ok()?,
        profile: sandbox_records::Profile::from_canonical(&hex::decode(values[2]).ok()?).ok()?,
        slots: values[3].parse().ok()?,
    })
}

/// The committed facts of an order's `lease_closed`, the whole bill of the rental: `paid` is the
/// seller's, `rent_refund` is the part of the rent that the customer gets back, and `refund` is
/// everything that the order returns to the customer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Closed {
    pub delivered: bool,
    pub closed_at: u64,
    pub starts_at: u64,
    pub ends_at: u64,
    pub paid: u128,
    pub rent_refund: u128,
    pub refund: u128,
}

/// §5: `lease_closed` of `order`.
pub fn lease_closed(event: &Event, order: &A64) -> Option<Closed> {
    let values = order_event(
        event,
        order,
        LEASE_CLOSED,
        &[
            ("closed_at", "u64"),
            ("delivered", "u64"),
            ("ends_at", "u64"),
            ("paid", "u128"),
            ("refund", "u128"),
            ("rent_refund", "u128"),
            ("starts_at", "u64"),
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
        ends_at: values[2].parse().ok()?,
        paid: values[3].parse().ok()?,
        refund: values[4].parse().ok()?,
        rent_refund: values[5].parse().ok()?,
        starts_at: values[6].parse().ok()?,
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

/// Section 5: only the order's failed internal release can reopen deletion.
pub fn failed_release(event: &Event, order: &A64) -> Option<(A64, [u8; 32], u64)> {
    let values = order_event(
        event,
        order,
        CALL_FAILED,
        &[
            ("cause_msg_hash", "data"),
            ("method", "u64"),
            ("status", "u64"),
            ("to", "address"),
        ],
    )?;
    if values[1].parse::<u64>().ok()? != crate::method_id("miner.order.release_daughter")
        || values[2].parse::<u64>().ok()? == 0
    {
        return None;
    }
    Some((
        address(values[3])?,
        hex32(values[0])?,
        values[2].parse().ok()?,
    ))
}

/// Extensions X12: the committed facts of a `tee.sandbox.rekey` of `order`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rekeyed {
    pub generation: u64,
    /// H(Rekey).
    pub binding_sha256: [u8; 32],
    pub boot_sha256: [u8; 32],
    pub evidence_sha256: [u8; 32],
    /// H(Session) of the new binding.
    pub session_sha256: [u8; 32],
    pub signature: [u8; 64],
}

/// Extensions X12: `tee.sandbox.rekey{binding_sha256,boot_sha256,evidence_sha256,generation,
/// session_sha256,signature}` of `order`.
pub fn rekey(event: &Event, order: &A64) -> Option<Rekeyed> {
    let values = order_event(
        event,
        order,
        REKEY,
        &[
            ("binding_sha256", "data"),
            ("boot_sha256", "data"),
            ("evidence_sha256", "data"),
            ("generation", "u64"),
            ("session_sha256", "data"),
            ("signature", "data"),
        ],
    )?;
    Some(Rekeyed {
        generation: values[3].parse().ok()?,
        binding_sha256: hex32(values[0])?,
        boot_sha256: hex32(values[1])?,
        evidence_sha256: hex32(values[2])?,
        session_sha256: hex32(values[4])?,
        signature: hex::decode(values[5]).ok()?.try_into().ok()?,
    })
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

/// Security Protocol S4, ASSIGNMENT: the verified order, Boot and typed facts of the co-signed
/// Assignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignmentData {
    pub decision: sandbox_records::Decision,
    pub order_init: sandbox_records::OrderInitV2,
    pub lease_nonce: [u8; 32],
    pub boot: sandbox_records::Boot,
    pub challenge: [u8; 32],
    /// The list and the salt whose hash the Assignment signs (Interfaces §2).
    pub parent_addresses: Vec<String>,
    pub salt: [u8; 32],
    pub assignment_pubkey: [u8; 32],
    pub assignment_signature: [u8; 64],
}

pub fn sign_assignment_request(order: &A64, data: &AssignmentData) -> Vec<u8> {
    sign_request(order, "ASSIGNMENT", |o| {
        let mut w = canon::obj(o);
        canon::hex(w.key("assignment_pubkey"), &data.assignment_pubkey);
        canon::hex(w.key("assignment_signature"), &data.assignment_signature);
        data.boot.encode(w.key("boot"));
        canon::hex(w.key("challenge"), &data.challenge);
        data.decision.encode(w.key("decision"));
        canon::hex(w.key("lease_nonce"), &data.lease_nonce);
        data.order_init.encode(w.key("order_init"));
        canon::array(w.key("parent_addresses"), &data.parent_addresses, |o, a| {
            canon::string(o, a)
        });
        canon::hex(w.key("salt"), &data.salt);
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

fn service_init(release: &NetworkRelease, seller_wallet_id: &[u8; 32]) -> sbc3::StableServiceInit {
    sbc3::StableServiceInit {
        network: release.network,
        vector: release.market_package_vector,
        seller_wallet_id: *seller_wallet_id,
        order_package: release.order_package,
    }
}

/// GOSH Sandbox §4: the seller's own service, the K1 address of its ServiceInit under the
/// release's service package.
pub fn service_address(release: &NetworkRelease, seller_wallet_id: &[u8; 32]) -> Result<A64, Skip> {
    service_init(release, seller_wallet_id)
        .address(&release.service_package)
        .map_err(|_| Skip::Config)
}

/// GOSH Sandbox Interfaces, "Service": the seller Wallet's own deployment of its service over the
/// published `code`. It brings the address, which holds `held`, to `funding`, at least the native
/// Init fee and the balance that a new account starts with (M G8).
pub fn service_deploy(
    release: &NetworkRelease,
    seller_wallet_id: &[u8; 32],
    code: &tee_market_api::StreamCode,
    funding: u128,
    held: u128,
) -> Result<WalletCall, Skip> {
    let init = service_init(release, seller_wallet_id);
    let wallet = init.seller_wallet().map_err(|_| Skip::Config)?;
    let owner = wallet[32..].try_into().map_err(|_| Skip::Config)?;
    let envelope = tee_market_api::k1::deploy_envelope(
        code,
        &owner,
        sbc3::STABLE_SERVICE_SALT,
        &init.to_bytes(),
    );
    let funding = funding.max(tee_market_api::INIT_FEE + tee_market_api::ACCOUNT_START);
    Ok(WalletCall {
        to: service_address(release, seller_wallet_id)?,
        method: crate::calls::DEPLOY.into(),
        body: json!({"bytes":hex::encode(envelope)}),
        value: funding.saturating_sub(held),
    })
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
/// key's strict signature over H(DaughterOrder) as `authorization`. New purchases use the
/// seller wallet; an existing paid order retains its original ordering wallet.
pub fn daughter_order(
    release: &NetworkRelease,
    order: &VerifiedOrder,
    purchase: &Purchase,
    seller: &ed25519_dalek::SigningKey,
    seller_wallet_id: &[u8; 32],
    seller_generation: u64,
    ordering_wallet_id: &[u8; 32],
) -> Result<(sandbox_records::DaughterOrderV2, WalletCall), Skip> {
    let seller_pubkey = *seller_wallet_id;
    let service = service_address(release, &seller_pubkey)?;
    let (network, vector) = (&release.network, &release.market_package_vector);
    let ordering_wallet =
        sbc3::wallet(network, vector, ordering_wallet_id).map_err(|_| Skip::Config)?;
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
    let record = sandbox_records::DaughterOrderV2 {
        order: record,
        seller_wallet_id: *seller_wallet_id,
        seller_generation,
        ordering_wallet_id: *ordering_wallet_id,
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
        "service": hex::encode(record.order.service),
        "lease": hex::encode(order.order),
        "lease_owner": hex::encode(order.terms.customer_pubkey),
        "lease_nonce": hex::encode(order.nonce),
        "lease_init_hash": hex::encode(order.init_hash),
        "version":2,"seller_wallet_id": hex::encode(seller_wallet_id),"seller_generation":seller_generation,
        "ordering_wallet_id": hex::encode(ordering_wallet_id),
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
                && order.terms.price_per_second >= config.min_price_per_second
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

    /// A `Done` order whose events are read no more: nothing asks for it again.
    pub fn forget(&mut self, order: &A64) {
        self.orders.remove(order);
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
pub(crate) mod tests;

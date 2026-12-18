//! R7: the module daughter class of the order contract (GOSH Sandbox §§3–5),
//! with its R2 order form and its R3 refunds.

use super::*;
use sandbox_records::crypto::{sha256, verify_strict};
use sandbox_records::{sbc3, DaughterOrder, Placement, Record, ServiceBinding};
use tee_market_api::{k1, platform};

pub(crate) const NOT_READY: u32 = 1005;
pub(crate) const CLOSED: u32 = 1006;
pub(crate) const NOT_COVERED: u32 = 1007;

/// An admitted daughter release with its immutable ServiceBinding digest and
/// its installed associations (X3): hosting profile, provider name and the
/// serving module release and generation they were admitted for.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DaughterRelease {
    release_id: [u8; 32],
    binding: [u8; 32],
    /// `u64::MAX` while it is not retired.
    retire_at: u64,
    profiles: Vec<([u8; 32], String, [u8; 32], u64)>,
}

impl DaughterRelease {
    pub(crate) fn is(&self, release_id: &[u8; 32]) -> bool {
        self.release_id == *release_id
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delivered {
    answer: [u8; 32],
    machine: [u8; 32],
    image: [u8; 32],
}

/// One pending daughter order: its terms frozen at R2 and its disposition.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Daughter {
    order: u64,
    wallet: Address,
    provider: u16,
    name: String,
    /// X3: the hosting profile digest frozen from the R1 entry.
    profile: [u8; 32],
    tenant: [u8; 32],
    release_id: [u8; 32],
    service: Address,
    seller_wallet: Address,
    lease: Address,
    binding: [u8; 32],
    module_release_id: [u8; 32],
    module_generation: u64,
    price: u128,
    /// The price is still held for its disposition.
    held: bool,
    delivery: Option<Delivered>,
    released: bool,
    /// The delivery hash (zero if undelivered) frozen by `delete_machine`.
    delete: Option<[u8; 32]>,
    /// The first accepted cleanup: answer digest and outcome.
    cleanup: Option<([u8; 32], u8)>,
    /// Read-only compatibility with the retired payout state. Never emitted.
    #[serde(default, rename = "refund", skip_serializing)]
    legacy_refund: u128,
    #[serde(default, rename = "in_flight", skip_serializing)]
    _legacy_sent: u128,
}

impl Daughter {
    fn done(&self) -> bool {
        self.cleanup.is_some() && !self.held
    }

    /// Keep a legacy returned principal in its original held price, then drop
    /// both retired wire fields. No outgoing-payment status survives this read.
    fn read_legacy(&mut self) -> Result<(), u32> {
        if self.legacy_refund != 0 {
            if self.legacy_refund != self.price || self.held {
                return Err(MALFORMED);
            }
            self.held = true;
        }
        self.legacy_refund = 0;
        self._legacy_sent = 0;
        Ok(())
    }
}

/// Drop retired serialization-only fields before any business decision.
pub(crate) fn read_legacy(state: &mut State) -> Result<(), u32> {
    for daughter in &mut state.daughters {
        daughter.read_legacy()?;
    }
    state.daughters.retain(|daughter| !daughter.done());
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingArgs {
    order_package: String,
    service_package: String,
    sponsor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OrderArgs {
    provider: u16,
    provider_name: String,
    hosting_profile_sha256: String,
    tenant_sha256: String,
    release_id: String,
    service: String,
    lease: String,
    lease_owner: String,
    lease_nonce: String,
    lease_init_hash: String,
    seller_pubkey: String,
    ordering_pubkey: String,
    module_release_id: String,
    module_generation: u64,
    service_binding: JsonObject<BindingArgs>,
    authorization: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmitArgs {
    release_id: String,
    hosting_profile_sha256: String,
    provider_name: String,
    service_binding_sha256: String,
    module_release_id: String,
    module_generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireArgs {
    release_id: String,
    retire_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveredArgs {
    order: u64,
    wallet: String,
    provider: u16,
    release_id: String,
    machine_id_sha256: String,
    image_id_sha256: String,
    delivery_answer_sha256: String,
    module_release_id: String,
    module_generation: u64,
    submitting_release_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderOnly {
    order: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Turnover {
    order: u64,
    module_generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeletionArgs {
    order: u64,
    wallet: String,
    provider: u16,
    release_id: String,
    delivery_answer_sha256: String,
    machine_id_sha256: String,
    image_id_sha256: String,
    answer_sha256: String,
    outcome: u8,
    module_release_id: String,
    module_generation: u64,
    submitting_release_id: String,
}

pub(crate) fn hex<const N: usize>(value: &str) -> Result<[u8; N], u32> {
    if value.len() != 2 * N {
        return Err(MALFORMED);
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(MALFORMED),
    };
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(value.as_bytes().chunks(2)) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(out)
}

fn address(value: &str) -> Result<Address, u32> {
    let raw: [u8; 64] = hex(value)?;
    Ok(Address::from(avm(raw)))
}

fn avm(raw: [u8; 64]) -> AccountAddress {
    let mut dapp_id = [0; 32];
    let mut account_id = [0; 32];
    dapp_id.copy_from_slice(&raw[..32]);
    account_id.copy_from_slice(&raw[32..]);
    AccountAddress {
        dapp_id,
        account_id,
    }
}

fn raw(a: Address) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(&a.dapp_id);
    out[32..].copy_from_slice(&a.account_id);
    out
}

/// The K1 package vector kept from init; an account without it has no
/// compatible daughter initialization (C15.3).
fn vector(state: &State) -> Result<sbc3::Vector, u32> {
    state
        .vector
        .as_deref()
        .and_then(|v| v.try_into().ok())
        .ok_or(NOT_READY)
}

fn shared(state: &State) -> Result<tee_market_api::Shared, u32> {
    sbc3::shared(&state.code_store.dapp_id, &vector(state)?).map_err(|_| NOT_READY)
}

/// An ordinary internal message: no external caller, no callback.
fn ordinary(input: &MessageInput<'_>) -> Result<(), u32> {
    match input.caller {
        Caller::Internal(_) if !input.message.is_callback() => Ok(()),
        _ => Err(UNAUTHORIZED),
    }
}

/// An ordinary internal message from exactly `from`.
fn sender_is(input: &MessageInput<'_>, from: AccountAddress) -> Result<(), u32> {
    authorize(input, from)
}

fn nitro(state: &State) -> Result<AccountAddress, u32> {
    let a = k1::verifier(&shared(state)?, platform::NITRO).ok_or(NOT_READY)?;
    Ok(avm(a.0))
}

fn u64_digits(v: u64) -> Vec<u8> {
    v.to_string().into_bytes()
}

/// The entry of a well-formed order number; `None` when it has no pending
/// daughter record (a miner order or a settled daughter order).
fn entry(state: &State, order: u64) -> Result<Option<usize>, u32> {
    if order == 0 || order > state.orders {
        return Err(MALFORMED);
    }
    Ok(state.daughters.iter().position(|d| d.order == order))
}

fn settle(state: &mut State, i: usize) {
    if state.daughters[i].done() {
        state.daughters.remove(i);
    }
}

fn data(name: &str, bytes: &[u8]) -> EventField {
    EventField {
        name: name.into(),
        value: EventValue::Data(bytes.to_vec()),
    }
}

fn u64_field(name: &str, v: u64) -> EventField {
    EventField {
        name: name.into(),
        value: EventValue::U64(v),
    }
}

fn u128_field(name: &str, v: u128) -> EventField {
    EventField {
        name: name.into(),
        value: EventValue::U128(v),
    }
}

/// `miner.order.admit_daughter` from the fixed K1 code contract (R7, X3):
/// installs the exact association tuple.
pub(crate) fn admit(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    sender_is(input, state.code_store.into())?;
    vector(state)?;
    let a: AdmitArgs = decode_json(input.message.body())?;
    let release_id = hex(&a.release_id)?;
    let profile = hex(&a.hosting_profile_sha256)?;
    let binding = hex(&a.service_binding_sha256)?;
    let module = hex(&a.module_release_id)?;
    if !a.provider_name.is_ascii() || a.provider_name.len() > 16 {
        return Err(MALFORMED);
    }
    // R7: an older notice never rolls the serving pair back: it creates no state and emits
    // nothing, also for a release not seen before.
    match state.serving {
        Some((r, g)) if g == a.module_generation && r != module => return Err(MALFORMED),
        Some((_, g)) if g > a.module_generation => return commit(input, state),
        _ => {}
    }
    let now = u64::from(input.context.block_time);
    let mut changed = false;
    let i = match state
        .daughter_releases
        .iter()
        .position(|r| r.release_id == release_id)
    {
        Some(i) if state.daughter_releases[i].binding != binding => return Err(MALFORMED),
        Some(i) => i,
        None => {
            if state.admitted.iter().any(|(id, _)| *id == release_id) {
                return Err(MALFORMED);
            }
            state.daughter_releases.push(DaughterRelease {
                release_id,
                binding,
                retire_at: u64::MAX,
                profiles: Vec::new(),
            });
            changed = true;
            state.daughter_releases.len() - 1
        }
    };
    let release = &mut state.daughter_releases[i];
    // X3: a profile's provider name is the one of its immutable K3 row.
    if release
        .profiles
        .iter()
        .any(|(p, name, ..)| *p == profile && *name != a.provider_name)
    {
        return Err(MALFORMED);
    }
    let tuple = (
        profile,
        a.provider_name.clone(),
        module,
        a.module_generation,
    );
    if !release.profiles.contains(&tuple) {
        if now >= release.retire_at {
            return Err(CLOSED);
        }
        release.profiles.push(tuple);
        changed = true;
    }
    if state.serving != Some((module, a.module_generation)) {
        state.serving = Some((module, a.module_generation));
        changed = true;
    }
    let mut output = commit(input, state)?;
    if changed {
        output.event_intents.push(event(
            input.destination,
            "tee.daughter_order.admitted",
            vec![
                data("hosting_profile_sha256", &profile),
                u64_field("module_generation", a.module_generation),
                data("module_release_id", &module),
                data("provider_name", a.provider_name.as_bytes()),
                data("release_id", &release_id),
                data("service_binding_sha256", &binding),
            ],
        )?);
    }
    Ok(output)
}

/// `miner.order.retire_daughter` from the fixed K1 code contract (R7).
pub(crate) fn retire(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    sender_is(input, state.code_store.into())?;
    vector(state)?;
    let r: RetireArgs = decode_json(input.message.body())?;
    let release_id = hex(&r.release_id)?;
    let release = state
        .daughter_releases
        .iter_mut()
        .find(|d| d.release_id == release_id)
        .ok_or(NOT_ADMITTED)?;
    let changed = release.retire_at != r.retire_at;
    release.retire_at = r.retire_at;
    let mut output = commit(input, state)?;
    if changed {
        output.event_intents.push(event(
            input.destination,
            "tee.daughter_order.retiring",
            vec![
                data("release_id", &release_id),
                u64_field("retire_at", r.retire_at),
            ],
        )?);
    }
    Ok(output)
}

/// R2/R7: the daughter form of `miner.order.order`.
pub(crate) fn order(
    input: &MessageInput<'_>,
    state: &mut State,
    args: OrderArgs,
) -> Result<MessageOutput, u32> {
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(UNAUTHORIZED);
    };
    if message.is_callback() {
        return Err(UNAUTHORIZED);
    }
    let release_id = hex(&args.release_id)?;
    let profile = hex(&args.hosting_profile_sha256)?;
    let tenant = hex(&args.tenant_sha256)?;
    let service = hex::<64>(&args.service)?;
    let lease = hex::<64>(&args.lease)?;
    let lease_owner = hex(&args.lease_owner)?;
    let lease_nonce = hex(&args.lease_nonce)?;
    let lease_init_hash = hex(&args.lease_init_hash)?;
    let seller_pubkey = hex(&args.seller_pubkey)?;
    let ordering_pubkey = hex(&args.ordering_pubkey)?;
    let module_release_id = hex(&args.module_release_id)?;
    let authorization = hex::<64>(&args.authorization)?;
    let b = &args.service_binding.0;
    let binding = ServiceBinding {
        service_package: hex(&b.service_package)?,
        order_package: hex(&b.order_package)?,
        sponsor: hex(&b.sponsor)?,
    };
    // GOSH Sandbox §4: the retained ServiceBinding sponsor is exactly 64 zero bytes.
    if !args.provider_name.is_ascii() || args.provider_name.len() > 16 || binding.sponsor != [0; 64]
    {
        return Err(MALFORMED);
    }
    let shared = shared(state)?;
    let gosh = state.code_store.dapp_id;
    let now = u64::from(input.context.block_time);
    let admitted = state
        .daughter_releases
        .iter()
        .find(|r| r.release_id == release_id && now < r.retire_at)
        .ok_or(NOT_ADMITTED)?;
    let admitted_binding = admitted.binding;
    // R2: the supplied serving pair is the latest R7-admitted one.
    if state.serving != Some((module_release_id, args.module_generation)) {
        return Err(NOT_READY);
    }
    // X3/R7: an installed association of exactly this release, profile, provider name and
    // the current serving pair, else not_ready (Canon Changes R2).
    if !admitted.profiles.iter().any(|(p, name, m, g)| {
        *p == profile
            && *name == args.provider_name
            && *m == module_release_id
            && *g == args.module_generation
    }) {
        return Err(NOT_READY);
    }
    let hosting = state
        .hosting
        .iter()
        .find(|entry| entry.number == args.provider)
        .ok_or(UNKNOWN_PROVIDER)?
        .clone();
    // X3: the exact profile of the admitted R1 entry, frozen in the paid record.
    if hosting.name != args.provider_name
        || hosting.profile_sha256.as_deref() != Some(args.hosting_profile_sha256.as_str())
        || sha256(&binding.to_canonical()) != admitted_binding
    {
        return Err(UNAUTHORIZED);
    }
    // GOSH Sandbox §4: the service from the reconstructed ServiceInit.
    let seller_wallet = k1::wallet(&shared, &seller_pubkey);
    let ordering_wallet = k1::wallet(&shared, &ordering_pubkey);
    let service_address = sbc3::ServiceInit {
        network: gosh,
        vector: vector(state)?,
        seller_key: seller_pubkey,
        order_package: binding.order_package,
        sponsor: binding.sponsor,
    }
    .address(&binding.service_package)
    .map_err(|_| NOT_READY)?;
    let derived_lease = sbc3::order_address(
        &binding.order_package,
        &lease_owner,
        &lease_nonce,
        &lease_init_hash,
    );
    let sender = raw(message.source.into());
    if sender != ordering_wallet.0
        || ordering_wallet == seller_wallet
        || service != service_address
        || lease != derived_lease
    {
        return Err(UNAUTHORIZED);
    }
    let attached = message
        .extra
        .into_iter()
        .find(|entry| entry.currency_id == SHELL)
        .map_or(0, |entry| entry.amount);
    let change = attached.checked_sub(hosting.price).ok_or(UNDERPAID)?;
    let number = state.orders.checked_add(1).ok_or(MALFORMED)?;
    let me = raw(input.destination.into());
    let signed = DaughterOrder {
        network: gosh,
        order_contract: me,
        order: number,
        service,
        lease,
        lease_owner,
        lease_nonce,
        lease_init_hash,
        ordering_wallet: sender,
        provider: args.provider,
        provider_name: args.provider_name.clone(),
        hosting_profile_sha256: profile,
        tenant_sha256: tenant,
        release_id,
        module_release_id,
        module_generation: args.module_generation,
        price: hosting.price,
    };
    if !verify_strict(
        &seller_pubkey,
        &sha256(&signed.to_canonical()),
        &authorization,
    ) {
        return Err(UNAUTHORIZED);
    }
    state.orders = number;
    state.daughters.push(Daughter {
        order: number,
        wallet: message.source.into(),
        provider: args.provider,
        name: hosting.name.clone(),
        profile,
        tenant,
        release_id,
        service: Address::from(avm(service)),
        seller_wallet: Address::from(avm(seller_wallet.0)),
        lease: Address::from(avm(lease)),
        binding: admitted_binding,
        module_release_id,
        module_generation: args.module_generation,
        price: hosting.price,
        held: true,
        delivery: None,
        released: false,
        delete: None,
        cleanup: None,
        legacy_refund: 0,
        _legacy_sent: 0,
    });
    let mut output = commit(input, state)?;
    output.event_intents.push(order_event(
        input.destination,
        number,
        message.source,
        &hosting,
        release_id,
    )?);
    output.event_intents.push(event(
        input.destination,
        "deploy.daughter.ordered",
        vec![
            u64_field("module_generation", args.module_generation),
            data("module_release_id", &module_release_id),
            u64_field("order", number),
            u64_field("provider", u64::from(args.provider)),
            data("release_id", &release_id),
            data("service", &service),
            data("wallet", &sender),
        ],
    )?);
    if let Some(change) = change_after_fee(change) {
        output
            .outbound_intents
            .push(receive_intent(message.source, change)?);
    }
    Ok(output)
}

/// The R7 recording receipt: `{order,module_generation,delivery_answer_sha256}`.
fn receipt(order: u64, generation: u64, answer: &[u8; 32]) -> Vec<u8> {
    let mut o = br#"{"order":"#.to_vec();
    o.extend_from_slice(&u64_digits(order));
    o.extend_from_slice(br#","module_generation":"#);
    o.extend_from_slice(&u64_digits(generation));
    o.extend_from_slice(br#","delivery_answer_sha256":""#);
    for b in answer {
        o.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    o.extend_from_slice(br#""}"#);
    o
}

/// `miner.order.daughter_delivered` from the fixed K1 code contract (K3, R7).
pub(crate) fn delivered(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    sender_is(input, state.code_store.into())?;
    vector(state)?;
    let a: DeliveredArgs = decode_json(input.message.body())?;
    let wallet = address(&a.wallet)?;
    let release_id = hex(&a.release_id)?;
    let module = hex(&a.module_release_id)?;
    hex::<32>(&a.submitting_release_id)?;
    let fact = Delivered {
        answer: hex(&a.delivery_answer_sha256)?,
        machine: hex(&a.machine_id_sha256)?,
        image: hex(&a.image_id_sha256)?,
    };
    let receipt = encode_bytes(&receipt(a.order, a.module_generation, &fact.answer))?;
    let Some(i) = entry(state, a.order)? else {
        let mut output = commit(input, state)?;
        output.callback_result_body = receipt;
        return Ok(output);
    };
    let d = &mut state.daughters[i];
    if d.wallet != wallet
        || d.provider != a.provider
        || d.release_id != release_id
        || d.module_release_id != module
        || d.module_generation != a.module_generation
    {
        return Err(UNAUTHORIZED);
    }
    let mut events = Vec::new();
    match d.delivery {
        Some(recorded) if recorded != fact => return Err(MALFORMED),
        Some(_) => {}
        // An accepted disposal request or a refund forecloses recording.
        None if d.delete.is_some() || !d.held => {}
        None => {
            d.delivery = Some(fact);
            d.held = false;
            events.push(event(
                input.destination,
                "deploy.daughter.recorded",
                vec![
                    data("delivery_answer_sha256", &fact.answer),
                    u64_field("order", a.order),
                ],
            )?);
        }
    }
    let mut output = commit(input, state)?;
    output.event_intents = events;
    output.callback_result_body = receipt;
    Ok(output)
}

/// `miner.order.release_daughter` from the exact lease frozen at R2 (R7).
pub(crate) fn release(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(UNAUTHORIZED);
    };
    if message.is_callback() {
        return Err(UNAUTHORIZED);
    }
    vector(state)?;
    let a: OrderOnly = decode_json(input.message.body())?;
    let Some(i) = entry(state, a.order)? else {
        return commit(input, state);
    };
    let operator = state.owner.account_id;
    let d = &mut state.daughters[i];
    if AccountAddress::from(d.lease) != message.source {
        return Err(UNAUTHORIZED);
    }
    if d.released {
        return commit(input, state);
    }
    d.released = true;
    let allocation = sha256(
        &Placement::Module {
            module_operator: operator,
            order: d.order,
            ordering_wallet: raw(d.wallet),
            provider: d.provider,
            hosting_profile_sha256: d.profile,
        }
        .to_canonical(),
    );
    let order = d.order;
    let mut output = commit(input, state)?;
    output.event_intents.push(event(
        input.destination,
        "deploy.daughter.released",
        vec![data("allocation", &allocation), u64_field("order", order)],
    )?);
    Ok(output)
}

/// `miner.order.delete_machine` from the original ordering wallet (R7).
pub(crate) fn delete(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    vector(state)?;
    let a: OrderOnly = decode_json(input.message.body())?;
    ordinary(input)?;
    let Some(i) = entry(state, a.order)? else {
        return commit(input, state);
    };
    let d = &mut state.daughters[i];
    sender_is(input, d.wallet.into())?;
    if d.delete.is_some() {
        return Err(CLOSED);
    }
    let frozen = match d.delivery {
        Some(fact) if d.released => fact.answer,
        Some(_) => return Err(NOT_READY),
        None => [0; 32],
    };
    d.delete = Some(frozen);
    let mut output = commit(input, state)?;
    output.event_intents.push(event(
        input.destination,
        "deploy.delete.order",
        vec![
            data("delivery_answer_sha256", &frozen),
            u64_field("order", a.order),
        ],
    )?);
    Ok(output)
}

/// `miner.order.confirm_daughter_deletion` from the fixed K1 Nitro verifier (R7).
pub(crate) fn confirm(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    sender_is(input, nitro(state)?)?;
    let a: DeletionArgs = decode_json(input.message.body())?;
    let wallet = address(&a.wallet)?;
    let release_id = hex(&a.release_id)?;
    let delivery = hex(&a.delivery_answer_sha256)?;
    let machine = hex(&a.machine_id_sha256)?;
    let image = hex(&a.image_id_sha256)?;
    let answer = hex(&a.answer_sha256)?;
    let module = hex(&a.module_release_id)?;
    hex::<32>(&a.submitting_release_id)?;
    if !matches!(a.outcome, 0 | 2) {
        return Err(MALFORMED);
    }
    let Some(i) = entry(state, a.order)? else {
        return commit(input, state);
    };
    let d = &mut state.daughters[i];
    let frozen = d.delete.ok_or(NOT_READY)?;
    let lineage = d
        .delivery
        .is_none_or(|f| f.machine == machine && f.image == image);
    if d.wallet != wallet
        || d.provider != a.provider
        || d.release_id != release_id
        || frozen != delivery
        || !lineage
    {
        return Err(UNAUTHORIZED);
    }
    if let Some(first) = d.cleanup {
        if first == (answer, a.outcome) {
            return commit(input, state);
        }
        return Err(CLOSED);
    }
    d.cleanup = Some((answer, a.outcome));
    if d.held
        && d.delivery.is_none()
        && a.outcome == 0
        && (module, a.module_generation) == (d.module_release_id, d.module_generation)
    {
        // Elective disposal by the original purchase module: proceeds.
        d.held = false;
    }
    settle(state, i);
    let mut output = commit(input, state)?;
    output.event_intents.push(event(
        input.destination,
        "deploy.delete.completed",
        vec![
            data("answer_sha256", &answer),
            u64_field("order", a.order),
            u64_field("outcome", u64::from(a.outcome)),
        ],
    )?);
    Ok(output)
}

/// `miner.order.transfer{order,module_generation}`: the K3 turnover
/// authorization refunds a still-held, undisposed price (R3, R7).
fn turnover(
    input: &MessageInput<'_>,
    state: &mut State,
    t: Turnover,
) -> Result<MessageOutput, u32> {
    sender_is(input, state.code_store.into())?;
    vector(state)?;
    let Some(i) = entry(state, t.order)? else {
        return commit(input, state);
    };
    let d = &mut state.daughters[i];
    if d.module_generation != t.module_generation {
        return Err(MALFORMED);
    }
    // A successor's cleanup leaves the held price for this decision (C15.8).
    if !d.held || d.delivery.is_some() {
        return commit(input, state);
    }
    send_refund(input, state, i)
}

/// One ordinary W2 refund of this order's original held price.
fn send_refund(
    input: &MessageInput<'_>,
    state: &mut State,
    i: usize,
) -> Result<MessageOutput, u32> {
    // R7: protect every held price before spending this payment's actual
    // outgoing route. No payment callback or later payout is recorded.
    if state.daughters[i].price == 0 {
        state.daughters[i].held = false;
        settle(state, i);
        return commit(input, state);
    }
    let costs = RECEIVE_RESERVE + PAID_DELIVERY_FEE;
    if reserved(state)?.saturating_add(costs) > balance(input) {
        return Err(NOT_COVERED);
    }
    let d = &mut state.daughters[i];
    let (amount, order, wallet) = (d.price, d.order, d.wallet);
    d.held = false;
    settle(state, i);
    let mut output = commit(input, state)?;
    output
        .outbound_intents
        .push(receive_intent(wallet.into(), amount)?);
    output.event_intents.push(event(
        input.destination,
        "deploy.daughter.refund_sent",
        vec![u128_field("amount", amount), u64_field("order", order)],
    )?);
    Ok(output)
}

/// `miner.order.transfer{order}` from the original ordering wallet (R3).
fn collect(input: &MessageInput<'_>, state: &mut State, order: u64) -> Result<MessageOutput, u32> {
    vector(state)?;
    ordinary(input)?;
    let i = entry(state, order)?.ok_or(CLOSED)?;
    let d = &state.daughters[i];
    sender_is(input, d.wallet.into())?;
    if d.held && d.cleanup.is_some_and(|(_, outcome)| outcome == 2) {
        return send_refund(input, state, i);
    }
    let behind = state.serving.is_some_and(|(_, g)| g > d.module_generation);
    if !d.held || d.delivery.is_some() || !behind {
        return Err(if d.held { NOT_READY } else { CLOSED });
    }
    // The wallet-funded zero-principal request for the K3 decision.
    let generation = d.module_generation;
    let mut body = br#"{"order":"#.to_vec();
    body.extend_from_slice(&u64_digits(order));
    body.extend_from_slice(br#","module_generation":"#);
    body.extend_from_slice(&u64_digits(generation));
    body.push(b'}');
    let mut output = commit(input, state)?;
    output.outbound_intents.push(OutboundIntent {
        input_index: 0,
        destination: state.code_store.into(),
        fuel_fee_shells: RECEIVE_RESERVE,
        extra: Vec::new(),
        method_id: TRANSFER,
        body: encode_bytes(&body)?,
    });
    // G11: a refusal comes back to `turnover_refused` (C16.1).
    output.callback_intents.push(CallbackIntent {
        outbound_index: 0,
        handler_method_id: TRANSFER,
    });
    output.event_intents.push(event(
        input.destination,
        "deploy.daughter.refund_requested",
        vec![
            u64_field("module_generation", generation),
            u64_field("order", order),
        ],
    )?);
    Ok(output)
}

/// `miner.order.transfer`: R3 `{amount}` from the operator, `{order}` from
/// an ordering wallet, `{order,module_generation}` from K3.
pub(crate) fn transfer(input: &MessageInput<'_>, state: &mut State) -> Result<MessageOutput, u32> {
    let body = input.message.body();
    if let Ok(t) = decode_json::<Turnover>(body) {
        return turnover(input, state, t);
    }
    if let Ok(o) = decode_json::<OrderOnly>(body) {
        return collect(input, state, o.order);
    }
    authorize(input, state.owner.into())?;
    if !matches!(input.message, CanonicalMessage::Internal(_)) {
        return Err(UNAUTHORIZED);
    }
    let transfer: Transfer = decode_json(body)?;
    let reserved = reserved(state)?;
    // R3/R7: held prices stay protected; the withdrawal pays the fixed outgoing
    // funding of its `receive` (G6), and AVM alone selects the route.
    let cost = transfer
        .amount
        .checked_add(RECEIVE_RESERVE + PAID_DELIVERY_FEE)
        .ok_or(MALFORMED)?;
    if cost > balance(input).saturating_sub(reserved) {
        return Err(MALFORMED);
    }
    let mut output = commit(input, state)?;
    output
        .outbound_intents
        .push(receive_intent(state.owner.into(), transfer.amount)?);
    Ok(output)
}

/// Original held prices are not the operator's (R7).
fn reserved(state: &State) -> Result<u128, u32> {
    state
        .daughters
        .iter()
        .map(|d| if d.held { d.price } else { 0 })
        .try_fold(0u128, u128::checked_add)
        .ok_or(MALFORMED)
}

/// G11: the callback of the K3 turnover request (handler
/// `miner.order.transfer`). A refusal emits
/// `tee.call.failed{to,method,status,cause_msg_hash}`; status 0 emits
/// nothing. The handler changes no state (C16.1, C16.2).
pub(crate) fn turnover_refused(
    input: &MessageInput<'_>,
    state: &State,
) -> Result<MessageOutput, u32> {
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(UNAUTHORIZED);
    };
    let header = message.callback.ok_or(UNAUTHORIZED)?;
    if message.source != AccountAddress::from(state.code_store) {
        return Err(UNAUTHORIZED);
    }
    let update = match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    };
    let mut output = MessageOutput::success(update);
    if header.status_code != 0 {
        output.event_intents.push(event(
            input.destination,
            "tee.call.failed",
            vec![
                data("cause_msg_hash", &header.cause_msg_hash),
                u64_field("method", message.method_id),
                u64_field("status", u64::from(header.status_code)),
                EventField {
                    name: "to".into(),
                    value: EventValue::Address(message.source),
                },
            ],
        )?);
    }
    Ok(output)
}

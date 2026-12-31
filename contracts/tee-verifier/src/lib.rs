#![forbid(unsafe_code)]

//! The three platform builds of the market's V1-V12 attestation contract.
//!
//! The internal deploy-owner contract may call `avm.code_upgrade` with an
//! empty ACUG payload. The state holds no policy, so it is kept unchanged.

#[cfg(not(any(feature = "snp", feature = "tdx", feature = "nitro")))]
compile_error!("select exactly one verifier platform: snp, tdx or nitro");
#[cfg(any(
    all(feature = "snp", feature = "tdx"),
    all(feature = "snp", feature = "nitro"),
    all(feature = "tdx", feature = "nitro")
))]
compile_error!("verifier platform features are mutually exclusive");

#[cfg(feature = "nitro")]
mod daughter;
mod identity;
mod json;
#[cfg(feature = "nitro")]
mod module_receipt;
#[cfg(feature = "nitro")]
mod nitro;
mod policy;
mod state;
mod wire;
// These two pure codecs are shared with the deployment program. They bring no
// client, provider, networking or deployment runtime into the contract.
#[cfg(feature = "nitro")]
#[allow(dead_code)]
#[path = "../../../crates/tee-deploy/src/answer.rs"]
mod answer;
#[cfg(feature = "nitro")]
#[allow(dead_code)]
#[path = "../../../crates/tee-deploy/src/certificate.rs"]
mod certificate;

use avm_contract_sdk::{
    encode_event_fields, CallbackIntent, Caller, CodeUpgradeIntent, Contract, EventField,
    EventIntent, EventKind, EventValue, MessageInput, MessageOutput, OutboundIntent,
    StateOutputMode, StateUpdate, CODE_UPGRADE_METHOD_ID,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use state::{Challenge, State};
#[cfg(any(feature = "snp", feature = "tdx"))]
use tee_miner_verifier::ReleasePolicy;
use tee_miner_verifier::{self as core, ReleaseLookup, VerificationPolicy, VerifyError};
use wire::Address;

const UNAUTHORIZED: u32 = 1001;
const NO_CHALLENGE: u32 = 1101;
const MALFORMED: u32 = 1002;
#[cfg(feature = "nitro")]
const BAD_ANSWER: u32 = 1103;
const FULL: u32 = 1004;
const NOT_COVERED: u32 = 1007;
pub use tee_market_api::CALL_FEE;
const SHELL_CURRENCY_ID: u32 = 2;

fn attached(input: &MessageInput<'_>) -> u128 {
    input
        .message
        .extra()
        .iter()
        .find(|a| a.currency_id == SHELL_CURRENCY_ID)
        .map_or(0, |a| a.amount)
}

/// Refuses a call that brings less than the fixed SHELL minimum.
fn paid(input: &MessageInput<'_>, minimum: u128) -> Result<(), u32> {
    if attached(input) < minimum {
        return Err(NOT_COVERED);
    }
    Ok(())
}
const MAX_MESSAGE_OUTPUT_BYTES: usize = 1_048_576;

pub struct TeeVerifier;

impl Contract for TeeVerifier {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        initialize(&input).unwrap_or_else(MessageOutput::failure)
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        process(&input).unwrap_or_else(MessageOutput::failure)
    }
}

#[derive(Default)]
struct Effects {
    events: Vec<EventIntent>,
    outbound: Vec<OutboundIntent>,
    /// G11: the callbacks requested on `outbound`, by its indices.
    callbacks: Vec<CallbackIntent>,
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput, u32> {
    if !input.state.is_empty() {
        return Err(MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| MALFORMED)?;
    let packages = deploy.init_data();
    if !identity::valid_init(packages) {
        return Err(MALFORMED);
    }
    // K1: the GOSH multisig, the deploy's owner_id, is at {owner_id, owner_id}.
    let owner = Address {
        dapp_id: deploy.owner_id(),
        account_id: deploy.owner_id(),
    };
    let state = State::new(owner, packages);
    let mut output = state
        .chunks()?
        .output(None, input.required_state_output_mode)?;
    output.event_intents.push(times_event(input, &state)?);
    bounded_output(output)
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput, u32> {
    if input.message.is_deploy() {
        return Err(MALFORMED);
    }
    // G11: the outcome of a daughter notification this contract sent (V12).
    #[cfg(feature = "nitro")]
    if input.message.is_callback() {
        return daughter::callback(input);
    }
    // V7: `receive` changes no state, so it reads none (G6). The state it returns is the contract's
    // own, so its output stays within the output limit.
    if input.message.method_id() == method_id("receive") {
        wire::empty(&wire::decode(input.message.body())?)?;
        return Ok(unchanged(input));
    }
    #[cfg(feature = "nitro")]
    if input.message.method_id() == tee_market_api::method::MODULE_RECEIPT_TERMINAL {
        return bounded_output(module_receipt::terminal(input)?);
    }
    let mut state = State::decode(input.state)?;
    if state.owner.dapp_id != input.destination.dapp_id {
        return Err(MALFORMED);
    }
    let old = state.chunks()?;
    if !old.matches(input.state) {
        return Err(MALFORMED);
    }
    let now = u64::from(input.context.block_time);
    let method = input.message.method_id();
    if method == CODE_UPGRADE_METHOD_ID {
        authorize(input, state.owner)?;
        if state.code_locked {
            return Err(UNAUTHORIZED);
        }
        let (intent, payload) = decode_upgrade_request(input.message.body())?;
        if !payload.is_empty() {
            return Err(MALFORMED);
        }
        let mut output = old.output(Some(&old), input.required_state_output_mode)?;
        output.code_upgrade_intent = Some(intent.clone());
        output.event_intents.push(event(
            input,
            "tee.code.selected",
            vec![
                (
                    "selected_code_id",
                    EventValue::Data(intent.target_selected_code_id.to_vec()),
                ),
                (
                    "code_hash",
                    EventValue::Data(intent.expected_code_hash.to_vec()),
                ),
            ],
        )?);
        return bounded_output(output);
    }
    #[cfg(feature = "nitro")]
    if method == method_id("tee.deploy_answer") {
        // Fresh markets use only V2 stable Wallet authority and retained
        // acceptance receipts. The obsolete selector admits no new work.
        return Err(MALFORMED);
    }
    #[cfg(feature = "nitro")]
    let old_receipt_count = state.module_receipts.len();
    // W4, V12: the module's wallet writes its registration in front of the call.
    let start = if method == method_id("tee.deploy_answer") {
        wire::MODULE_REGISTRATION_LEN
    } else {
        #[cfg(feature = "nitro")]
        if method == method_id("tee.deploy_answer_v2") {
            nitro::MODULE_REGISTRATION_V2_LEN
        } else {
            0
        }
        #[cfg(not(feature = "nitro"))]
        0
    };
    let value = wire::decode(input.message.body().get(start..).ok_or(MALFORMED)?)?;
    // `prepare_collateral` is priced by the entry it stores (`platform_call`).
    if method == method_id("tee.challenge")
        || method == method_id("tee.verify")
        || method == method_id("tee.deploy_answer")
        || method == method_id("tee.deploy_answer_v2")
    {
        // SNP/TDX challenge and verification require an internal caller.
        // Classify that refusal before checking the call's attached fee.
        #[cfg(any(feature = "snp", feature = "tdx"))]
        if method != method_id("tee.deploy_answer") {
            caller(input)?;
        }
        paid(input, CALL_FEE)?;
    }
    let mut adds_challenge = false;
    let mut inserts_cache = false;
    let mut effects = if method == method_id("tee.admit") {
        let mut admit = wire::admit(&value)?;
        authorize(input, state.code_store())?;
        // V2: repeated admission preserves the cutoff, including after retirement.
        if let Some(held) = state.admitted.get(&admit.release)? {
            admit.entry.retire_at = held.retire_at;
        }
        state.admitted.put(admit.release, &admit.entry)?;
        Effects::default()
    } else if method == method_id("tee.retire") {
        let (release, retire_at) = wire::retire(&value)?;
        authorize(input, state.code_store())?;
        let mut admission = state
            .admitted
            .get(&release)?
            .filter(|entry| now < entry.retire_at)
            .ok_or(MALFORMED)?;
        admission.retire_at = retire_at;
        state.admitted.put(release, &admission)?;
        Effects::default()
    } else if method == method_id("tee.challenge") {
        wire::empty(&value)?;
        let caller = caller(input)?;
        let previous = state.challenges.live(caller, now).map(|(index, _)| index);
        adds_challenge = previous.is_none();
        challenge(input, &mut state, caller, previous)?
    } else if method == method_id("tee.set_times") {
        let (challenge, registration) = wire::times(&value)?;
        authorize(input, state.owner)?;
        state.challenge_s = challenge;
        state.registration_s = registration;
        Effects {
            events: vec![times_event(input, &state)?],
            outbound: Vec::new(),
            callbacks: Vec::new(),
        }
    } else if method == method_id("lock_code") {
        wire::empty(&value)?;
        authorize(input, state.owner)?;
        let mut effects = Effects::default();
        if !state.code_locked {
            state.code_locked = true;
            effects.events.push(event(
                input,
                "tee.code.locked",
                vec![(
                    "selected_code_id",
                    EventValue::Data(input.selected_code_id.to_vec()),
                )],
            )?);
        }
        effects
    } else if method == method_id("tee.verify") {
        verify(input, &mut state, &value)?
    } else {
        let (effects, inserted) = platform_call(input, &mut state, method, &value)?;
        inserts_cache = inserted;
        effects
    };
    // The verified business tariff is separate from the actual outbound native
    // reserves, delivery charges, callback charges and onward attached funding.
    // Refuse the whole authenticated execution if its actual outgoing route is
    // not funded by this caller. A semantic refusal with no outbound keeps only
    // the existing tariff; no new balance or refund bookkeeping is introduced.
    if !effects.outbound.is_empty() {
        let costs = effects
            .outbound
            .iter()
            .try_fold(CALL_FEE, |total, message| {
                let value = message
                    .extra
                    .iter()
                    .try_fold(0u128, |v, x| v.checked_add(x.amount))?;
                total
                    .checked_add(message.fuel_fee_shells)?
                    .checked_add(tee_market_api::DELIVERY_FEE)?
                    .checked_add(value)
            })
            .and_then(|total| {
                total.checked_add(
                    (effects.callbacks.len() as u128).checked_mul(tee_market_api::CALLBACK_FEE)?,
                )
            })
            .ok_or(FULL)?;
        paid(input, costs)?;
    }
    state.cleanup(now);
    let updated = state.chunks()?;
    // Receipt insertion must fit both existing public partitions and the
    // reserved admission region; rejection is atomic, old obligations survive.
    #[cfg(feature = "nitro")]
    if state.module_receipts.len() > old_receipt_count {
        updated.check_cache_room()?;
        updated.check_challenge_room()?;
    }
    // Active authenticated hits insert nothing, just as challenge renewals
    // use an existing slot. Every new or expired-key insertion pays the current
    // quota even when expiry cleanup makes the final cache smaller.
    if inserts_cache {
        updated.check_cache_room()?;
    } else if adds_challenge {
        updated.check_challenge_room()?;
    }
    let mut output = updated.output(Some(&old), input.required_state_output_mode)?;
    output.event_intents.append(&mut effects.events);
    output.outbound_intents.append(&mut effects.outbound);
    output.callback_intents.append(&mut effects.callbacks);
    bounded_output(output)
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn platform_call(
    input: &MessageInput<'_>,
    state: &mut State,
    method: u64,
    value: &Value,
) -> Result<(Effects, bool), u32> {
    if method != method_id("tee.prepare_collateral") {
        return Err(MALFORMED);
    }
    let (evidence, collateral) = wire::preparation(value)?;
    // Only a call that brings SHELL can pay for the entry it stores.
    caller(input)?;
    paid(input, CALL_FEE)?;
    let now = u64::from(input.context.block_time);
    let prepared = tee_miner_verifier_avm::prepare_collateral(
        input,
        &evidence,
        &collateral,
        &fixed_policy(now)?,
    )
    .map_err(tee_miner_verifier_avm::contract_status)?;
    // Only an actually authenticated prepared result can enter this map. A
    // repeated active hash leaves its exact state bytes unchanged.
    let (expires_at, inserted) = match state.cache.get(&prepared.cache_hash) {
        Some(cache) if cache.expires_at() > now => (cache.expires_at(), false),
        _ => {
            paid(input, tee_market_api::VERIFIER_PREPARE_VALUE)?;
            state.cache.insert(
                prepared.cache_hash,
                state::Cache::new(
                    prepared.cache_hash,
                    prepared.collateral_expires_at,
                    &prepared.cache,
                )?,
            );
            (prepared.collateral_expires_at, true)
        }
    };
    let caller = match input.caller {
        Caller::Internal(address) => Address::from(address).bytes(),
        Caller::External(_) => return Err(UNAUTHORIZED),
    };
    Ok((
        Effects {
            events: vec![event(
                input,
                "tee.collateral",
                vec![
                    ("caller", EventValue::Data(caller.to_vec())),
                    ("cache_key", EventValue::Data(prepared.cache_hash.to_vec())),
                    ("expires_at", EventValue::U64(expires_at)),
                ],
            )?],
            outbound: Vec::new(),
            callbacks: Vec::new(),
        },
        inserted,
    ))
}

#[cfg(feature = "nitro")]
fn platform_call(
    input: &MessageInput<'_>,
    state: &mut State,
    method: u64,
    value: &Value,
) -> Result<(Effects, bool), u32> {
    if method == method_id("tee.deploy_answer") || method == method_id("tee.deploy_answer_v2") {
        nitro::deploy_answer(input, state, value).map(|effects| (effects, false))
    } else {
        Err(MALFORMED)
    }
}

fn challenge(
    input: &MessageInput<'_>,
    state: &mut State,
    caller: Address,
    previous: Option<usize>,
) -> Result<Effects, u32> {
    let mut hash = Sha256::new();
    hash.update(b"tee-verifier/v1/challenge\0");
    hash.update(Address::from(input.destination).bytes());
    hash.update(caller.bytes());
    hash.update(input.context.block_rand);
    hash.update(state.counter.to_be_bytes());
    let nonce: [u8; 32] = hash.finalize().into();
    state.counter = state.counter.checked_add(1).ok_or(FULL)?;
    let issued_at = u64::from(input.context.block_time);
    let expires_at = issued_at + u64::from(state.challenge_s);
    state.challenges.put(
        caller,
        previous,
        Challenge {
            nonce,
            issued_at,
            expires_at,
            code: None,
        },
    );
    Ok(Effects {
        events: vec![event(
            input,
            "tee.challenge",
            vec![
                ("caller", EventValue::Data(caller.bytes().to_vec())),
                ("nonce", EventValue::Data(nonce.to_vec())),
                ("expires_at", EventValue::U64(expires_at)),
            ],
        )?],
        outbound: Vec::new(),
        callbacks: Vec::new(),
    })
}

fn verify(input: &MessageInput<'_>, state: &mut State, value: &Value) -> Result<Effects, u32> {
    let call = wire::verification(value)?;
    let caller = caller(input)?;
    let now = u64::from(input.context.block_time);
    let (index, mut challenge) = state
        .challenges
        .live(caller, now)
        .filter(|(_, entry)| entry.code.is_none())
        .ok_or(NO_CHALLENGE)?;
    let context = tee_miner_verifier_avm::verification_context(input, challenge.nonce);
    let policy = fixed_policy(now)?;
    let mut lookup = |key| release_policy(state, &policy, now, key);
    let verified = match (&call.collateral, call.cache_key) {
        (Some(collateral), None) => core::verify_attestation_with_release_lookup(
            &call.evidence,
            collateral,
            &policy,
            &context,
            &mut lookup,
        ),
        (None, Some(key)) => {
            let cache = state
                .cache
                .get(&key)
                .filter(|entry| now < entry.expires_at())
                .ok_or(MALFORMED)?;
            core::verify_attestation_cached_with_release_lookup(
                &call.evidence,
                cache.bytes(),
                &key,
                &policy,
                &context,
                &mut lookup,
            )
        }
        _ => return Err(MALFORMED),
    }
    .and_then(|(tee, csp)| {
        let entry = state
            .admitted
            .get(&tee.release_id)
            .map_err(|_| VerifyError::MalformedInput)?
            .filter(|entry| now < entry.retire_at)
            .ok_or(VerifyError::ReleaseRejected)?;
        #[cfg(feature = "nitro")]
        if entry.module
            && call.module_wallet.is_none()
            && !csp.as_ref().is_some_and(|id| entry.csp_ids.contains(id))
        {
            return Err(VerifyError::InvalidBinding);
        }
        #[cfg(feature = "nitro")]
        if let Some(request) = &call.module_wallet {
            // The one-time challenge and attestation remain verified first.
            // A V2 module must additionally prove that its actual attested
            // key is authorized now by the canonical stable Wallet.
            if !entry.module
                || csp.as_ref().is_some_and(|id| entry.csp_ids.contains(id))
                || caller != state.wallet(request.identity.wallet_id)
                || call.owner.dapp_id != call.owner.account_id
            {
                return Err(VerifyError::InvalidBinding);
            }
            // V2 module self-submission: the canonical Wallet's authenticated
            // immutable owner is the operator. The owner's genuine key setter
            // delegated ordinary Wallet work to the current operational key.
            let proof = nitro::current_authority(input, state, request.identity)
                .map_err(|_| VerifyError::InvalidBinding)?;
            if proof.owner.0 != call.owner.bytes() {
                return Err(VerifyError::InvalidBinding);
            }
            let key = proof.operational_key;
            let binding_hash = wire::fixed::<32>(&call.binding["binding_hash"])
                .map_err(|_| VerifyError::InvalidBinding)?;
            let mut context_hash = Sha256::new();
            context_hash.update(challenge.nonce);
            context_hash.update(binding_hash);
            let digest = nitro::identity_digest(
                state,
                request.identity,
                tee_market_api::module_identity::REGISTRATION,
                &context_hash.finalize().into(),
            )
            .map_err(|_| VerifyError::InvalidBinding)?;
            if key != tee.miner_pubkey
                || nitro::verify_signature(&key, &digest, &request.signature).is_err()
            {
                return Err(VerifyError::InvalidBinding);
            }
        }
        Ok((tee, csp, entry))
    });
    let code = verified
        .as_ref()
        .err()
        .map_or(0, |error| tee_miner_verifier_avm::contract_status(*error));
    challenge.code = Some(code);
    state.challenges.put(caller, Some(index), challenge);
    let mut effects = Effects {
        events: vec![event(
            input,
            "tee.verify.result",
            vec![
                ("caller", EventValue::Data(caller.bytes().to_vec())),
                ("code", EventValue::U64(code.into())),
            ],
        )?],
        outbound: Vec::new(),
        callbacks: Vec::new(),
    };
    // A core refusal is a committed semantic result. SDK failure would roll
    // the one-time challenge back and allow the same report to be tried again.
    let Ok((tee, csp, entry)) = verified else {
        return Ok(effects);
    };
    let expires_at = (now + u64::from(state.registration_s))
        .min(tee.collateral_expires_at)
        .min(entry.retire_at);
    let evidence = if csp.as_ref().is_some_and(|id| entry.csp_ids.contains(id)) {
        "vlek"
    } else if entry.module {
        "module"
    } else {
        "none"
    };
    // V6: a module's registration goes to the wallet of its key.
    let wallet = if evidence == "module" {
        #[cfg(feature = "nitro")]
        let identity = call
            .module_wallet
            .as_ref()
            .map_or(tee.miner_pubkey, |request| request.identity.wallet_id);
        #[cfg(not(feature = "nitro"))]
        let identity = tee.miner_pubkey;
        state.wallet(identity)
    } else {
        call.owner
    };
    let hw_identity = match &tee.hw_identity {
        tee_miner_verifier::HardwareIdentity::Nitro => Vec::new(),
        identity => serde_json::to_vec(identity).map_err(|_| MALFORMED)?,
    };
    effects.events.push(event(
        input,
        "tee.verified",
        vec![
            ("wallet", EventValue::Data(wallet.bytes().to_vec())),
            ("miner_pubkey", EventValue::Data(tee.miner_pubkey.to_vec())),
            ("hw_identity", EventValue::Data(hw_identity)),
            #[cfg(feature = "nitro")]
            (
                "operator",
                EventValue::Data(if call.module_wallet.is_some() {
                    call.owner.account_id.to_vec()
                } else {
                    caller.account_id.to_vec()
                }),
            ),
            ("expires_at", EventValue::U64(expires_at)),
        ],
    )?);
    let body = serde_json::json!({"tee":tee,"submitter":caller.value(),"binding":call.binding,"evidence":evidence,"expires_at":expires_at,"nitro_epoch":policy::nitro_epoch(now)?});
    #[cfg(feature = "nitro")]
    let body = if let Some(request) = call.module_wallet {
        let mut body = body;
        body["module_wallet"] = request.identity.value();
        body
    } else {
        body
    };
    effects
        .outbound
        .push(send(wallet, "tee.verified", &body, VERIFIED_RESERVE)?);
    Ok(effects)
}

/// V4: the policy fixed in the code that is in force at `now` (K4).
fn fixed_policy(now: u64) -> Result<VerificationPolicy, u32> {
    serde_json::from_slice(policy::in_force(now)?).map_err(|_| MALFORMED)
}

fn release_policy(
    state: &State<'_>,
    fixed: &VerificationPolicy,
    now: u64,
    key: ReleaseLookup,
) -> Result<VerificationPolicy, VerifyError> {
    let mut policy = fixed.clone();
    let malformed = |_| VerifyError::MalformedInput;
    match key {
        #[cfg(any(feature = "snp", feature = "tdx"))]
        ReleaseLookup::Tdx(release_id) | ReleaseLookup::SnpDstack(release_id) => {
            if let Some(entry) = state
                .admitted
                .get(&release_id)
                .map_err(malformed)?
                .filter(|entry| now < entry.retire_at)
            {
                policy.releases.push(ReleasePolicy {
                    release_id,
                    os_images: wire::typed(&entry.measurements["os_images"]).map_err(malformed)?,
                });
            }
        }
        #[cfg(feature = "snp")]
        ReleaseLookup::SnpUki(measurement) => {
            policy
                .snp
                .uki
                .extend(state.admitted.uki(&measurement, now).map_err(malformed)?);
        }
        #[cfg(feature = "nitro")]
        ReleaseLookup::Nitro { release_id, pcr0 } => {
            if let Some(entry) = state
                .admitted
                .get(&release_id)
                .map_err(malformed)?
                .filter(|entry| now < entry.retire_at)
            {
                let wanted = hex::encode(pcr0);
                let configured = entry.measurements["pcr0"]
                    .as_array()
                    .ok_or(VerifyError::MalformedInput)?;
                if configured
                    .iter()
                    .any(|value| value.as_str() == Some(&wanted))
                {
                    policy
                        .nitro
                        .as_mut()
                        .ok_or(VerifyError::PolicyRejected)?
                        .pcr0
                        .push(pcr0);
                }
            }
        }
        _ => return Err(VerifyError::UnsupportedEvidence),
    }
    Ok(policy)
}

fn times_event(input: &MessageInput<'_>, state: &State) -> Result<EventIntent, u32> {
    event(
        input,
        "tee.verifier.times",
        vec![
            ("challenge_s", EventValue::U64(state.challenge_s.into())),
            (
                "registration_s",
                EventValue::U64(state.registration_s.into()),
            ),
        ],
    )
}

fn method_id(name: &str) -> u64 {
    u64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .expect("fixed method id"),
    )
}

fn caller(input: &MessageInput<'_>) -> Result<Address, u32> {
    if input.message.is_callback() {
        return Err(UNAUTHORIZED);
    }
    match input.caller {
        Caller::Internal(address) => Ok(address.into()),
        _ => Err(UNAUTHORIZED),
    }
}

fn authorize(input: &MessageInput<'_>, expected: Address) -> Result<(), u32> {
    if caller(input)? == expected {
        Ok(())
    } else {
        Err(UNAUTHORIZED)
    }
}

fn decode_upgrade_request(body: &[u8]) -> Result<(CodeUpgradeIntent, &[u8]), u32> {
    let payload = body.get(72..).ok_or(MALFORMED)?;
    let length = u32::try_from(payload.len()).map_err(|_| MALFORMED)?;
    if body.get(..4) != Some(b"ACUG") || body.get(68..72) != Some(length.to_le_bytes().as_slice()) {
        return Err(MALFORMED);
    }
    Ok((
        CodeUpgradeIntent {
            target_selected_code_id: body[4..36].try_into().map_err(|_| MALFORMED)?,
            expected_code_hash: body[36..68].try_into().map_err(|_| MALFORMED)?,
        },
        payload,
    ))
}

fn event(
    input: &MessageInput<'_>,
    name: &str,
    fields: Vec<(&str, EventValue)>,
) -> Result<EventIntent, u32> {
    let mut fields: Vec<_> = fields
        .into_iter()
        .map(|(name, value)| EventField {
            name: name.into(),
            value,
        })
        .collect();
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: method_id(name),
        event_name: name.into(),
        topics: vec![Address::from(input.destination).bytes().to_vec()],
        fields_binary: encode_event_fields(&fields).map_err(|_| MALFORMED)?,
    })
}

/// G6: the FUEL reserve, in SHELL, that this contract sets and pays for its reply `tee.verified` (#7)
/// to a wallet: the cost of the wallet's handler at the costliest state and body the canon allows,
/// measured in `.github/contract-memory/outbound-reserves.json`. The sender supplies it on every route.
// Current owner Wallet accepts tee.verified at up to 6.628541 SHELL of
// compute + ending memory in the verified SDK 0.8.0-pre.2 receiver vectors.
// This measured class is independent of the fixed delivery fee and tariff.
pub const VERIFIED_RESERVE: u128 = tee_market_api::VERIFIER_REPLY_FUEL;
/// G6 reserve for the seller wallet's largest legal deployment answer (#33)
/// on the pinned AVM SDK profile.
// Current receiver vectors measured success 1.409471, failure 1.292828
// SHELL (compute + memory, excluding delivery); keep one result class.
pub const DEPLOY_ORDER_RESERVE: u128 = tee_market_api::VERIFIER_DEPLOY_RESULT_FUEL;
/// Conservative automatic daughter delivery/disposal notification receiver reserve.
/// The sender cannot prove a historical MinerOrder target uses indexed storage.
pub const NOTIFY_RESERVE: u128 = tee_market_api::VERIFIER_NOTIFY_FUEL;

/// G6: every outbound carries the measured reserve of its receiver's handler, never the inbound one.
fn send(
    destination: Address,
    name: &str,
    body: &Value,
    fuel_fee_shells: u128,
) -> Result<OutboundIntent, u32> {
    let mut body = body.clone();
    body.sort_all_objects();
    Ok(OutboundIntent {
        input_index: 0,
        destination: destination.into(),
        fuel_fee_shells,
        extra: Vec::new(),
        method_id: method_id(name),
        body: wire::abi(&serde_json::to_vec(&body).map_err(|_| MALFORMED)?)?,
    })
}

/// The output of a call that changes no state (V7): the state as it is, in the mode the runtime
/// requires.
fn unchanged(input: &MessageInput<'_>) -> MessageOutput {
    MessageOutput::success(match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    })
}

fn bounded_output(output: MessageOutput) -> Result<MessageOutput, u32> {
    let bytes = avm_contract_sdk::encode_message_output(&output).map_err(|_| MALFORMED)?;
    if bytes.len() > MAX_MESSAGE_OUTPUT_BYTES {
        return Err(FULL);
    }
    Ok(output)
}

avm_contract_sdk::export_message_contract!(TeeVerifier);

#[cfg(test)]
mod ordered_outbound_tests {
    use super::*;

    #[test]
    fn outbound_json_order_does_not_depend_on_serde_map_features() {
        let body = serde_json::json!({"z":9,"a":{"z":2,"a":1}});
        let original = body.to_string();
        let sent = send(Address::from_bytes([0; 64]), "tee.verified", &body, 1).unwrap();
        assert_eq!(
            wire::bytes(&sent.body).unwrap(),
            br#"{"a":{"a":1,"z":2},"z":9}"#
        );
        assert_eq!(body.to_string(), original);
    }
}

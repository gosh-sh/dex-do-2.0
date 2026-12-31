//! The decoding of the events that the deployment module follows (market 3.1, D1, D3): the same
//! rows whether the Block Manager or the local stand serves them.

use crate::{
    answer,
    orders::{ChainInputs, ChainSnapshot, DeployOrder, DeployResult, RefusedCall},
    registration::{Challenge, POLICY_REJECTED},
};
use tee_seller::avm_events::Event;

type Error = Box<dyn std::error::Error>;

pub(crate) fn decode_event(
    event: &Event,
    inputs: &ChainInputs,
    wallet: Option<[u8; 64]>,
    snapshot: &mut ChainSnapshot,
) -> Result<(), Error> {
    let emitter: [u8; 64] = bytes(&[&event.src_dapp_id[..], &event.src_account[..]].concat())?;
    let name = &event.event_name[..];
    if event.kind != "EXTERNAL" {
        return Ok(());
    }
    // P10: an event that does not have the form its rule fixes is skipped.
    if name == "tee.release.added" && emitter == inputs.code_store {
        if let Ok(release) = module_release(event) {
            snapshot.module_release = Some(release);
        }
        return Ok(());
    }
    if name == "tee.verifier.times" && emitter == inputs.nitro_verifier {
        if let Ok(challenge_s) = challenge_lifetime(event) {
            snapshot.challenge_s = Some(challenge_s);
        }
        return Ok(());
    }
    if emitter == inputs.nitro_verifier {
        if let Some(wallet) = wallet {
            registration(event, &wallet, snapshot)?;
        }
        // V1, K4: another policy or release can admit what the last one refused.
        if ["tee.code.selected", "tee.release.admitted"].contains(&name) {
            snapshot
                .verified
                .take_if(|(_, code)| POLICY_REJECTED.contains(code));
        }
    }
    // K4: a malformed selection fails the read closed.
    if name == "tee.code.selected" && emitter == inputs.nitro_verifier {
        snapshot.nitro_selection = Some(code_selection(event)?);
        return Ok(());
    }
    if wallet == Some(emitter) {
        if let Some(proof) = inputs.authority(&emitter, event) {
            snapshot.module_authority = Some(proof);
            snapshot.registration_active = false;
            snapshot.verified = None;
            return Ok(());
        }
    }
    if name == "tee.module.active_v2" {
        if let Ok((key, operator, id, generation)) = module_active(event) {
            if inputs.wallet_of(&id) != emitter {
                return Ok(());
            }
            let prior = (emitter, operator, key);
            if !snapshot.prior_module_wallets.contains(&prior) {
                snapshot.prior_module_wallets.push(prior);
            }
            if wallet == Some(emitter)
                && snapshot.module_authority.is_some_and(|p| {
                    p.wallet_id == id
                        && p.generation == generation
                        && p.operational_key == key
                        && key != [0; 32]
                })
            {
                snapshot.operator = Some(operator);
                snapshot.registration_active = true;
            }
        }
        return Ok(());
    }
    if name == "tee.call.failed" && wallet == Some(emitter) {
        if let Ok(Some(refusal)) = answer_refused(event, &inputs.nitro_verifier) {
            snapshot.answer_refusals.push(refusal);
        }
        return Ok(());
    }
    // V12: a refused daughter notification of the Nitro verifier contract or of K3.
    if name == "tee.call.failed" && [inputs.nitro_verifier, inputs.code_store].contains(&emitter) {
        if let Ok(refused) = refused_call(event, emitter) {
            snapshot.refused_calls.push(refused);
        }
        return Ok(());
    }
    if name == "deploy.order" {
        let _ = decode_deployment(event, emitter, snapshot);
        return Ok(());
    }
    if name == "deploy.result" && emitter == inputs.nitro_verifier {
        decode_deployment(event, emitter, snapshot)?;
    }
    Ok(())
}

/// V3, V5: the challenge of the module's own `wallet` and the result that consumes it.
fn registration(
    event: &Event,
    wallet: &[u8; 64],
    snapshot: &mut ChainSnapshot,
) -> Result<(), Error> {
    if event.field("caller", "data") != Some(&hex::encode(wallet)) {
        return Ok(());
    }
    match event.event_name.as_str() {
        "tee.challenge" => {
            let expires_at = event
                .field("expires_at", "u64")
                .ok_or("invalid challenge")?;
            snapshot.challenge = Some(Challenge {
                nonce: bytes(event.field("nonce", "data").ok_or("invalid challenge")?)?,
                expires_at: expires_at.parse()?,
            });
            snapshot.verified = None;
        }
        "tee.verify.result" => {
            let code = event
                .field("code", "u64")
                .ok_or("invalid result")?
                .parse()?;
            if let Some(challenge) = snapshot.challenge.take() {
                snapshot.verified = Some((challenge.nonce, code));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The values of an event whose fields are exactly `names`, each with its kind.
fn fields<'a, const N: usize>(
    event: &'a Event,
    names: [(&str, &str); N],
) -> Result<[&'a str; N], Error> {
    if event.fields.len() != N {
        return Err("invalid event fields".into());
    }
    let mut values = [""; N];
    for ((name, kind), value) in names.into_iter().zip(&mut values) {
        let field = event.fields.iter().find(|field| field.name == name);
        let field = field.ok_or("missing event field")?;
        if field.kind != kind {
            return Err("wrong event value type".into());
        }
        *value = field.value.as_deref().ok_or("missing event value")?;
    }
    Ok(values)
}

/// As `fields`, of an event whose fields must also stand in the order of `names`.
fn ordered<'a, const N: usize>(
    event: &'a Event,
    names: [(&str, &str); N],
) -> Result<[&'a str; N], Error> {
    if !event
        .fields
        .iter()
        .map(|f| &f.name[..])
        .eq(names.map(|n| n.0))
    {
        return Err("invalid event fields".into());
    }
    fields(event, names)
}

fn bytes<const N: usize>(value: &str) -> Result<[u8; N], Error> {
    Ok(hex::decode(value)?
        .try_into()
        .map_err(|_| "invalid event data size")?)
}

/// Adds the order or the result summary of an event to the snapshot.
pub(crate) fn decode_deployment(
    event: &Event,
    emitter: [u8; 64],
    snapshot: &mut ChainSnapshot,
) -> Result<(), Error> {
    if event.event_name == "deploy.order" {
        let [name, order, _, provider, release_id, wallet] = ordered(
            event,
            [
                ("name", "data"),
                ("order", "u64"),
                ("price", "u128"),
                ("provider", "u64"),
                ("release_id", "data"),
                ("wallet", "data"),
            ],
        )?;
        let _: u16 = provider.parse()?;
        snapshot.orders.push(DeployOrder {
            order_contract: emitter,
            order: order.parse()?,
            wallet: bytes(wallet)?,
            provider: String::from_utf8(hex::decode(name)?)?,
            release_id: bytes(release_id)?,
        });
    } else {
        let [answer_sha256, attempt, code, failed_ids, image_id_sha256, kind, machine_id_sha256, operator, order, step, wallet] =
            ordered(
                event,
                [
                    ("answer_sha256", "data"),
                    ("attempt", "u64"),
                    ("code", "data"),
                    ("failed_ids", "data"),
                    ("image_id_sha256", "data"),
                    ("kind", "u64"),
                    ("machine_id_sha256", "data"),
                    ("operator", "data"),
                    ("order", "u64"),
                    ("step", "u64"),
                    ("wallet", "data"),
                ],
            )?;
        let failed_ids = hex::decode(failed_ids)?;
        if failed_ids.len() % 4 != 0 || failed_ids.len() > 64 {
            return Err("invalid result failed ids".into());
        }
        let code: [u8; 32] = bytes(code)?;
        let end = code.iter().position(|byte| *byte == 0).unwrap_or(32);
        if !code[..end].is_ascii() || code[end..].iter().any(|byte| *byte != 0) {
            return Err("invalid result error code padding".into());
        }
        let step = match step {
            "0" => answer::Step::Request,
            "1" => answer::Step::Order,
            "2" => answer::Step::Upload,
            "3" => answer::Step::Start,
            "4" => answer::Step::Certify,
            "5" => answer::Step::Stop,
            _ => return Err("invalid result step".into()),
        };
        let result = DeployResult {
            nitro_verifier: emitter,
            order: order.parse()?,
            wallet: bytes(wallet)?,
            operator: bytes(operator)?,
            attempt: attempt.parse()?,
            kind: kind.parse()?,
            step,
            code: std::str::from_utf8(&code[..end])?.to_owned(),
            machine_id_sha256: bytes(machine_id_sha256)?,
            image_id_sha256: bytes(image_id_sha256)?,
            answer_sha256: bytes(answer_sha256)?,
            failed_ids: failed_ids.as_chunks::<4>().0.to_vec(),
        };
        if !result.valid() {
            return Err("invalid result summary".into());
        }
        if result.kind == 0 {
            let of = (result.operator, result.order);
            snapshot.succeeded_at.insert(of, event.time);
        }
        snapshot.results.push(result);
    }
    Ok(())
}

/// The `code_hash` of a `tee.code.selected{selected_code_id, code_hash}`, two
/// Data32 fields in any order (K4).
pub(crate) fn code_selection(event: &Event) -> Result<[u8; 32], Error> {
    let [selected, code_hash] =
        fields(event, [("selected_code_id", "data"), ("code_hash", "data")])?;
    let _: [u8; 32] = bytes(selected)?;
    bytes(code_hash)
}

/// The original W1 ingress nonce of a wallet's `tee.call.failed{to, nonce, status}` (G11) whose
/// `to` is `nitro_verifier`.
pub(crate) fn answer_refused(
    event: &Event,
    nitro_verifier: &[u8; 64],
) -> Result<Option<(u64, u64)>, Error> {
    let [to, nonce, status] = fields(
        event,
        [("to", "address"), ("nonce", "u64"), ("status", "u64")],
    )?;
    let refusal = (nonce.parse()?, status.parse()?);
    Ok((address(to)? == *nitro_verifier).then_some(refusal))
}

/// The nonce and the target of a wallet's `tee.wallet.sent{body_sha256, method, nonce, to, value}`
/// (W1).
#[cfg(any(test, feature = "test-stand"))]
pub(crate) fn sent(event: &Event) -> Result<(u64, [u8; 64]), Error> {
    let names = [
        ("body_sha256", "data"),
        ("method", "u64"),
        ("nonce", "u64"),
        ("to", "address"),
        ("value", "u128"),
    ];
    let [_, _, nonce, to, _] = fields(event, names)?;
    Ok((nonce.parse()?, address(to)?))
}

fn address(value: &str) -> Result<[u8; 64], Error> {
    let (dapp, account) = value.split_once(':').ok_or("invalid event address")?;
    bytes(&[dapp, account].concat())
}

/// The call of `source` that its `tee.call.failed{to, method, status, cause_msg_hash, ticket}`
/// (G11) names.
fn refused_call(event: &Event, source: [u8; 64]) -> Result<RefusedCall, Error> {
    let names = [
        ("cause_msg_hash", "data"),
        ("method", "u64"),
        ("status", "u64"),
        ("ticket", "u64"),
        ("to", "address"),
    ];
    let [cause, method, status, ticket, to] = fields(event, names)?;
    let _: u64 = status.parse()?;
    let _: [u8; 32] = bytes(cause)?;
    Ok(RefusedCall {
        source,
        to: address(to)?,
        method: method.parse()?,
        ticket: ticket.parse()?,
        at: event.time,
    })
}

/// W3: the stable identity and exact operational generation of this registration.
type ActiveModule = ([u8; 32], [u8; 32], [u8; 32], u64);
pub(crate) fn module_active(event: &Event) -> Result<ActiveModule, Error> {
    let [key, release, operator, epoch, id, generation] = fields(
        event,
        [
            ("module_pubkey", "data"),
            ("release_id", "data"),
            ("operator", "data"),
            ("nitro_epoch", "u64"),
            ("wallet_id", "data"),
            ("generation", "u64"),
        ],
    )?;
    let _: [u8; 32] = bytes(release)?;
    epoch.parse::<u64>()?;
    Ok((
        bytes(key)?,
        bytes(operator)?,
        bytes(id)?,
        generation.parse()?,
    ))
}

/// The module release that a `tee.release.added` names (K3).
pub(crate) fn module_release(event: &Event) -> Result<[u8; 32], Error> {
    let names = [("module_release_id", "data"), ("snapshot_hash", "data")];
    let [release, snapshot] = ordered(event, names)?;
    let _: [u8; 32] = bytes(snapshot)?;
    bytes(release)
}

/// `challenge_s` of a `tee.verifier.times` whose two lifetimes are u64 values
/// in V11's u32 range and at least 1 (§3.1, V11).
pub(crate) fn challenge_lifetime(event: &Event) -> Result<u32, Error> {
    let times = ordered(event, [("challenge_s", "u64"), ("registration_s", "u64")])?;
    let [challenge, registration] = times.map(str::parse::<u32>);
    let (challenge, registration) = (challenge?, registration?);
    if challenge == 0 || registration == 0 {
        return Err("invalid lifetime".into());
    }
    Ok(challenge)
}

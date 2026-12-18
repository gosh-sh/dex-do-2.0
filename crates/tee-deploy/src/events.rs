//! The decoding of the canonical AVM event frames that the deployment module follows (market
//! 3.1, D1, D3): the same frames whether a proved Block Manager row or the local stand serves them.

use crate::{
    answer, event_log_capnp,
    orders::{ChainInputs, ChainSnapshot, DeployOrder, DeployResult},
};
use capnp::message::{Reader, ReaderOptions, SegmentArray};
use std::collections::BTreeMap;

pub(crate) fn decode_event(
    bytes: &[u8],
    inputs: &ChainInputs,
    wallet: Option<[u8; 64]>,
    snapshot: &mut ChainSnapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) || bytes.len() > 8 * 1024 * 1024 {
        return Err("invalid event size".into());
    }
    let segments = [bytes];
    let options = ReaderOptions {
        traversal_limit_in_words: Some(1024 * 1024),
        nesting_limit: 64,
    };
    let reader = Reader::new(SegmentArray::new(&segments), options);
    if !reader.is_canonical()? {
        return Err("noncanonical event".into());
    }
    let event = reader.get_root::<event_log_capnp::avm_event::Reader<'_>>()?;
    let dapp: [u8; 32] = event.get_src_dapp()?.try_into()?;
    let account: [u8; 32] = event.get_src_account()?.try_into()?;
    let _: [u8; 32] = event.get_tx_hash()?.try_into()?;
    let emitter: [u8; 64] = [dapp.as_slice(), account.as_slice()]
        .concat()
        .try_into()
        .map_err(|_| "invalid emitter")?;
    let kind = event.get_kind()?;
    let name = event.get_event_name()?.to_str()?;
    if kind != event_log_capnp::EventKind::External {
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
    if name == "tee.policy" && emitter == inputs.nitro_verifier {
        if let Ok(Some(effective_at)) = critical_nitro_change(event) {
            snapshot.critical_nitro.push(effective_at);
        }
        return Ok(());
    }
    // K4: a malformed selection fails the read closed.
    if name == "tee.code.selected" && emitter == inputs.nitro_verifier {
        snapshot.nitro_selection = Some(code_selection(event)?);
        return Ok(());
    }
    if name == "tee.module.active" && wallet == Some(emitter) {
        snapshot.registration_active = true;
        if let Ok((_, operator)) = module_active(event) {
            snapshot.operator = Some(operator);
        }
        return Ok(());
    }
    if name == "tee.module.active" {
        // D3: an earlier module wallet, only the canonical wallet of its module key (W3, V8).
        if let Ok((module_pubkey, operator)) = module_active(event) {
            if inputs.wallet_of(&module_pubkey) == emitter
                && !snapshot.prior_module_wallets.contains(&(emitter, operator))
            {
                snapshot.prior_module_wallets.push((emitter, operator));
            }
        }
        return Ok(());
    }
    if name == "tee.call.failed" && wallet == Some(emitter) {
        // G11, D3: a historical method-only event has no nonce and matches nothing.
        if let Ok(Some(refusal)) = answer_refused(event, &inputs.nitro_verifier) {
            snapshot.answer_refusals.push(refusal);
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

/// Adds the order or the result summary of an event to the snapshot.
pub(crate) fn decode_deployment(
    event: event_log_capnp::avm_event::Reader<'_>,
    emitter: [u8; 64],
    snapshot: &mut ChainSnapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    let event_name = event.get_event_name()?.to_str()?;
    let mut fields = BTreeMap::new();
    let mut previous = "";
    for field in event.get_fields()?.iter() {
        let name = field.get_name()?.to_str()?;
        if name <= previous {
            return Err("unsorted event fields".into());
        }
        previous = name;
        fields.insert(name, field.get_value()?);
    }
    let data = |name| -> Result<&[u8], Box<dyn std::error::Error>> {
        match fields.get(name).ok_or("missing event field")?.which()? {
            event_log_capnp::event_value::DataValue(value) => Ok(value?),
            _ => Err("wrong event data type".into()),
        }
    };
    let number = |name| -> Result<u64, Box<dyn std::error::Error>> {
        match fields.get(name).ok_or("missing event field")?.which()? {
            event_log_capnp::event_value::U64Value(value) => Ok(value),
            _ => Err("wrong event integer type".into()),
        }
    };
    let order = number("order")?;
    let wallet = data("wallet")?.try_into()?;
    if event_name == "deploy.order" {
        if fields.len() != 6 {
            return Err("invalid order fields".into());
        }
        u16::try_from(number("provider")?)?;
        if !matches!(
            fields.get("price").ok_or("missing price")?.which()?,
            event_log_capnp::event_value::U128Value(_)
        ) {
            return Err("wrong price type".into());
        }
        snapshot.orders.push(DeployOrder {
            order_contract: emitter,
            order,
            wallet,
            provider: std::str::from_utf8(data("name")?)?.to_owned(),
            release_id: data("release_id")?.try_into()?,
        });
    } else {
        if fields.len() != 11 {
            return Err("invalid result fields".into());
        }
        let failed_ids = data("failed_ids")?;
        if failed_ids.len() % 4 != 0 || failed_ids.len() > 64 {
            return Err("invalid result failed ids".into());
        }
        let code = data("code")?;
        if code.len() != 32 {
            return Err("invalid result error code size".into());
        }
        let end = code.iter().position(|byte| *byte == 0).unwrap_or(32);
        if !code[..end].is_ascii() || code[end..].iter().any(|byte| *byte != 0) {
            return Err("invalid result error code padding".into());
        }
        let step = match number("step")? {
            0 => answer::Step::Request,
            1 => answer::Step::Order,
            2 => answer::Step::Upload,
            3 => answer::Step::Start,
            4 => answer::Step::Certify,
            5 => answer::Step::Stop,
            _ => return Err("invalid result step".into()),
        };
        let result = DeployResult {
            nitro_verifier: emitter,
            order,
            wallet,
            operator: data("operator")?.try_into()?,
            attempt: u32::try_from(number("attempt")?)?,
            kind: number("kind")?,
            step,
            code: std::str::from_utf8(&code[..end])?.to_owned(),
            machine_id_sha256: data("machine_id_sha256")?.try_into()?,
            image_id_sha256: data("image_id_sha256")?.try_into()?,
            answer_sha256: data("answer_sha256")?.try_into()?,
            failed_ids: failed_ids.as_chunks::<4>().0.to_vec(),
        };
        if !result.valid() {
            return Err("invalid result summary".into());
        }
        snapshot.results.push(result);
    }
    Ok(())
}

/// The `effective_at` of a `tee.policy` whose `critical` is 1 and whose scope
/// names the platform `nitro`, or none for another change; `scope` is ASCII,
/// `effective_at` a u64 and `critical` one byte, 0 or 1 (§3.1, K4).
pub(crate) fn critical_nitro_change(
    event: event_log_capnp::avm_event::Reader<'_>,
) -> Result<Option<u64>, Box<dyn std::error::Error>> {
    let fields = event.get_fields()?;
    if fields.len() != 3 {
        return Err("invalid policy fields".into());
    }
    let (mut critical, mut effective_at, mut scope) = (false, 0, &[][..]);
    for (field, name) in fields.iter().zip(["critical", "effective_at", "scope"]) {
        if field.get_name()?.to_str()? != name {
            return Err("invalid event field name".into());
        }
        match (name, field.get_value()?.which()?) {
            ("critical", event_log_capnp::event_value::DataValue(data)) => {
                critical = match data? {
                    [0] => false,
                    [1] => true,
                    _ => return Err("invalid critical flag".into()),
                }
            }
            ("effective_at", event_log_capnp::event_value::U64Value(value)) => effective_at = value,
            ("scope", event_log_capnp::event_value::DataValue(data)) => {
                scope = data?;
                if !scope.is_ascii() {
                    return Err("invalid policy scope".into());
                }
            }
            _ => return Err("invalid policy field".into()),
        }
    }
    let nitro = scope.split(|&byte| byte == b':').next() == Some(&b"nitro"[..]);
    Ok((critical && nitro).then_some(effective_at))
}

/// The `code_hash` of a `tee.code.selected{selected_code_id, code_hash}`, two
/// Data32 fields in any order (K4).
pub(crate) fn code_selection(
    event: event_log_capnp::avm_event::Reader<'_>,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let fields = event.get_fields()?;
    let (mut selected, mut code_hash) = (None, None);
    for field in fields.iter() {
        let slot = match field.get_name()?.to_str()? {
            "selected_code_id" => &mut selected,
            "code_hash" => &mut code_hash,
            _ => return Err("invalid selection field".into()),
        };
        let event_log_capnp::event_value::DataValue(data) = field.get_value()?.which()? else {
            return Err("invalid selection field".into());
        };
        let value: [u8; 32] = data?.try_into()?;
        if slot.replace(value).is_some() {
            return Err("duplicate selection field".into());
        }
    }
    selected.ok_or("missing selected code")?;
    Ok(code_hash.ok_or("missing code hash")?)
}

/// The values of an event whose fields are exactly `names`, in order, all bytes.
pub(crate) fn data_fields<'a, const N: usize>(
    event: event_log_capnp::avm_event::Reader<'a>,
    names: [&str; N],
) -> Result<[&'a [u8]; N], Box<dyn std::error::Error>> {
    let fields = event.get_fields()?;
    if fields.len() as usize != N {
        return Err("invalid event fields".into());
    }
    let mut values: [&[u8]; N] = [&[]; N];
    for ((field, name), value) in fields.iter().zip(names).zip(&mut values) {
        if field.get_name()?.to_str()? != name {
            return Err("invalid event field name".into());
        }
        match field.get_value()?.which()? {
            event_log_capnp::event_value::DataValue(data) => *value = data?,
            _ => return Err("wrong event data type".into()),
        }
    }
    Ok(values)
}

/// The `nonce`, the `to` address and the `status`, if any, of a wallet event.
pub(crate) type NonceToStatus = (u64, Vec<u8>, Option<u64>);

/// The nonce and destination of a wallet event whose fields are exactly `names` (in any order),
/// with `nonce` u64 and `to` an address.
pub(crate) fn nonce_and_to(
    event: event_log_capnp::avm_event::Reader<'_>,
    names: [&str; 3],
) -> Result<NonceToStatus, Box<dyn std::error::Error>> {
    let fields = event.get_fields()?;
    let mut seen = [false; 3];
    let (mut nonce, mut to, mut status) = (None, None, None);
    for field in fields.iter() {
        let name = field.get_name()?.to_str()?;
        let index = names
            .iter()
            .position(|known| *known == name)
            .ok_or("unknown event field")?;
        if std::mem::replace(&mut seen[index], true) {
            return Err("duplicate event field".into());
        }
        match (name, field.get_value()?.which()?) {
            ("nonce", event_log_capnp::event_value::U64Value(value)) => nonce = Some(value),
            ("to", event_log_capnp::event_value::Address(address)) => {
                let address = address?;
                to = Some([address.get_dapp_id()?, address.get_account_id()?].concat());
            }
            ("status", event_log_capnp::event_value::U64Value(value)) => status = Some(value),
            ("nonce" | "to" | "status", _) => return Err("wrong event value type".into()),
            _ => {}
        }
    }
    if seen != [true; 3] {
        return Err("missing event field".into());
    }
    Ok((
        nonce.ok_or("missing nonce")?,
        to.ok_or("missing to")?,
        status,
    ))
}

/// The original W1 ingress nonce of a wallet's `tee.call.failed{to, nonce, status}` (G11) whose
/// `to` is `nitro_verifier`. A historical method-only event has no nonce and matches nothing.
pub(crate) fn answer_refused(
    event: event_log_capnp::avm_event::Reader<'_>,
    nitro_verifier: &[u8; 64],
) -> Result<Option<(u64, u64)>, Box<dyn std::error::Error>> {
    let (nonce, to, status) = nonce_and_to(event, ["to", "nonce", "status"])?;
    let status = status.ok_or("missing status")?;
    Ok((to == nitro_verifier[..]).then_some((nonce, status)))
}

/// `module_pubkey` and `operator` of a `tee.module.active{module_pubkey, release_id, operator,
/// nitro_epoch}` (W3).
pub(crate) fn module_active(
    event: event_log_capnp::avm_event::Reader<'_>,
) -> Result<([u8; 32], [u8; 32]), Box<dyn std::error::Error>> {
    let fields = event.get_fields()?;
    if fields.len() != 4 {
        return Err("invalid module registration fields".into());
    }
    let (mut key, mut operator) = (None, None);
    for field in fields.iter() {
        match (field.get_name()?.to_str()?, field.get_value()?.which()?) {
            ("module_pubkey", event_log_capnp::event_value::DataValue(value)) if key.is_none() => {
                key = Some(value?.try_into()?)
            }
            ("operator", event_log_capnp::event_value::DataValue(value)) if operator.is_none() => {
                operator = Some(value?.try_into()?)
            }
            ("release_id", event_log_capnp::event_value::DataValue(value)) => {
                let _: [u8; 32] = value?.try_into()?;
            }
            ("nitro_epoch", event_log_capnp::event_value::U64Value(_)) => {}
            _ => return Err("invalid module registration field".into()),
        }
    }
    Ok((
        key.ok_or("missing module key")?,
        operator.ok_or("missing operator")?,
    ))
}

/// The module release that a `tee.release.added` names (K3).
pub(crate) fn module_release(
    event: event_log_capnp::avm_event::Reader<'_>,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let [release, snapshot] = data_fields(event, ["module_release_id", "snapshot_hash"])?;
    let _: [u8; 32] = snapshot.try_into()?;
    Ok(release.try_into()?)
}

/// `challenge_s` of a `tee.verifier.times` whose two lifetimes are u64 values
/// in V11's u32 range and at least 1 (§3.1, V11).
pub(crate) fn challenge_lifetime(
    event: event_log_capnp::avm_event::Reader<'_>,
) -> Result<u32, Box<dyn std::error::Error>> {
    let fields = event.get_fields()?;
    if fields.len() != 2 {
        return Err("invalid times fields".into());
    }
    let mut times = [0; 2];
    for ((field, name), time) in fields
        .iter()
        .zip(["challenge_s", "registration_s"])
        .zip(&mut times)
    {
        if field.get_name()?.to_str()? != name {
            return Err("invalid event field name".into());
        }
        match field.get_value()?.which()? {
            event_log_capnp::event_value::U64Value(value) if value != 0 => {
                *time = u32::try_from(value)?
            }
            _ => return Err("invalid lifetime".into()),
        }
    }
    Ok(times[0])
}

//! Indexed machine storage. The legacy JSON header remains understood so an
//! existing account is never silently stripped of an outstanding obligation.
//! Fresh daughter orders use fixed-size records and an aggregate held balance.
use super::*;
use daughter::{Daughter, DaughterRelease, Delivered};

const MAGIC: &[u8; 4] = b"MO02";
const ANCHORED_MAGIC: &[u8; 4] = b"MO03";
const VECTOR: usize = sandbox_records::sbc3::VECTOR_LEN;
const ANCHORED_VECTOR: usize = sandbox_records::sbc3::CONFIGURED_VECTOR_LEN;
const HEAD: usize = 4 + OWNER_KEY_BYTES + 4 + 64 + 64 + 1 + VECTOR + 1 + 41 + 8 + 16 + 4;
const ANCHORED_HEAD: usize = HEAD + ANCHORED_VECTOR - VECTOR;
const ROW: usize =
    8 + 64 + 2 + 17 + 32 + 32 + 32 + 64 + 64 + 64 + 32 + 32 + 8 + 16 + 1 + 97 + 1 + 33 + 34;

pub(crate) struct Layout {
    head: usize,
    cold_end: usize,
    rewrite_metadata: bool,
    pub(crate) held: u128,
    selected: Option<(usize, u128)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cold {
    #[serde(deserialize_with = "deserialize_hosting")]
    hosting: Vec<Hosting>,
    admitted: Vec<([u8; 32], u64)>,
    daughter_releases: Vec<DaughterRelease>,
}
#[derive(Serialize)]
struct ColdRef<'a> {
    hosting: &'a [Hosting],
    admitted: &'a [([u8; 32], u64)],
    daughter_releases: &'a [DaughterRelease],
}
struct Read<'a>(&'a [u8]);
impl<'a> Read<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], u32> {
        let a = self
            .0
            .get(..N)
            .ok_or(MALFORMED)?
            .try_into()
            .map_err(|_| MALFORMED)?;
        self.0 = &self.0[N..];
        Ok(a)
    }
    fn byte(&mut self) -> Result<u8, u32> {
        Ok(self.take::<1>()?[0])
    }
    fn flag(&mut self) -> Result<bool, u32> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(MALFORMED),
        }
    }
    fn u64(&mut self) -> Result<u64, u32> {
        Ok(u64::from_le_bytes(self.take()?))
    }
    fn u128(&mut self) -> Result<u128, u32> {
        Ok(u128::from_le_bytes(self.take()?))
    }
    fn address(&mut self) -> Result<Address, u32> {
        Ok(Address {
            dapp_id: self.take()?,
            account_id: self.take()?,
        })
    }
    fn option<const N: usize>(&mut self) -> Result<Option<[u8; N]>, u32> {
        let yes = self.flag()?;
        let bytes = self.take()?;
        if yes {
            Ok(Some(bytes))
        } else if bytes.iter().all(|b| *b == 0) {
            Ok(None)
        } else {
            Err(MALFORMED)
        }
    }
}
fn addr(out: &mut Vec<u8>, a: Address) {
    out.extend(a.dapp_id);
    out.extend(a.account_id);
}
fn opt<const N: usize>(out: &mut Vec<u8>, v: Option<[u8; N]>) {
    out.push(u8::from(v.is_some()));
    out.extend(v.unwrap_or([0; N]));
}
fn encode_row(d: &Daughter) -> Result<Vec<u8>, u32> {
    if !d.name.is_ascii() || d.name.len() > 16 {
        return Err(MALFORMED);
    }
    let mut out = Vec::with_capacity(ROW);
    out.extend(d.order.to_le_bytes());
    addr(&mut out, d.wallet);
    out.extend(d.provider.to_le_bytes());
    out.push(d.name.len() as u8);
    let mut name = [0; 16];
    name[..d.name.len()].copy_from_slice(d.name.as_bytes());
    out.extend(name);
    out.extend(d.profile);
    out.extend(d.tenant);
    out.extend(d.release_id);
    addr(&mut out, d.service);
    addr(&mut out, d.seller_wallet);
    addr(&mut out, d.lease);
    out.extend(d.binding);
    out.extend(d.module_release_id);
    out.extend(d.module_generation.to_le_bytes());
    out.extend(d.price.to_le_bytes());
    out.push(u8::from(d.held));
    opt(
        &mut out,
        d.delivery.map(|x| {
            let mut b = [0; 96];
            b[..32].copy_from_slice(&x.answer);
            b[32..64].copy_from_slice(&x.machine);
            b[64..].copy_from_slice(&x.image);
            b
        }),
    );
    out.push(u8::from(d.released));
    opt(&mut out, d.delete);
    opt(
        &mut out,
        d.cleanup.map(|(h, o)| {
            let mut b = [0; 33];
            b[..32].copy_from_slice(&h);
            b[32] = o;
            b
        }),
    );
    debug_assert_eq!(out.len(), ROW);
    Ok(out)
}
fn decode_row(raw: &[u8]) -> Result<Daughter, u32> {
    if raw.len() != ROW {
        return Err(MALFORMED);
    }
    let mut r = Read(raw);
    let order = r.u64()?;
    let wallet = r.address()?;
    let provider = u16::from_le_bytes(r.take()?);
    let n = r.byte()? as usize;
    let bytes = r.take::<16>()?;
    if n > 16 || !bytes[..n].is_ascii() || bytes[n..].iter().any(|b| *b != 0) {
        return Err(MALFORMED);
    }
    let name = String::from_utf8(bytes[..n].to_vec()).map_err(|_| MALFORMED)?;
    let profile = r.take()?;
    let tenant = r.take()?;
    let release_id = r.take()?;
    let service = r.address()?;
    let seller_wallet = r.address()?;
    let lease = r.address()?;
    let binding = r.take()?;
    let module_release_id = r.take()?;
    let module_generation = r.u64()?;
    let price = r.u128()?;
    let held = r.flag()?;
    let delivery = r.option::<96>()?.map(|b| Delivered {
        answer: b[..32].try_into().unwrap(),
        machine: b[32..64].try_into().unwrap(),
        image: b[64..].try_into().unwrap(),
    });
    let released = r.flag()?;
    let delete = r.option()?;
    let cleanup = r
        .option::<33>()?
        .map(|b| (b[..32].try_into().unwrap(), b[32]));
    if !r.0.is_empty() {
        return Err(MALFORMED);
    }
    Ok(Daughter {
        order,
        wallet,
        provider,
        name,
        profile,
        tenant,
        release_id,
        service,
        seller_wallet,
        lease,
        binding,
        module_release_id,
        module_generation,
        price,
        held,
        delivery,
        released,
        delete,
        cleanup,
    })
}
fn cold(state: &State) -> Result<Vec<u8>, u32> {
    serde_json::to_vec(&ColdRef {
        hosting: &state.hosting,
        admitted: &state.admitted,
        daughter_releases: &state.daughter_releases,
    })
    .map_err(|_| MALFORMED)
}
fn head_len(state: &State) -> Result<usize, u32> {
    match state.vector.as_deref().map(|v| v.len()) {
        None | Some(VECTOR) => Ok(HEAD),
        Some(ANCHORED_VECTOR) => Ok(ANCHORED_HEAD),
        _ => Err(MALFORMED),
    }
}
fn header(state: &State, held: u128, cold_len: usize, total: usize) -> Result<Vec<u8>, u32> {
    let head = head_len(state)?;
    let mut out = Vec::with_capacity(head);
    out.extend(
        u32::try_from(total.checked_sub(4).ok_or(MALFORMED)?)
            .map_err(|_| FULL)?
            .to_le_bytes(),
    );
    out.extend(state.owner.account_id);
    out.extend(if head == HEAD { MAGIC } else { ANCHORED_MAGIC });
    addr(&mut out, state.owner);
    addr(&mut out, state.code_store);
    out.push(u8::from(state.code_locked));
    if let Some(vector) = state.vector.as_deref() {
        sandbox_records::sbc3::Vector::parse(vector).map_err(|_| MALFORMED)?;
        out.push(1);
        out.extend_from_slice(vector);
    } else {
        opt::<VECTOR>(&mut out, None);
    }
    opt::<40>(
        &mut out,
        state.serving.map(|(h, g)| {
            let mut b = [0; 40];
            b[..32].copy_from_slice(&h);
            b[32..].copy_from_slice(&g.to_le_bytes());
            b
        }),
    );
    out.extend(state.orders.to_le_bytes());
    out.extend(held.to_le_bytes());
    out.extend(u32::try_from(cold_len).map_err(|_| FULL)?.to_le_bytes());
    debug_assert_eq!(out.len(), head);
    Ok(out)
}
pub(crate) fn decode(raw: &[u8], load_metadata: bool) -> Result<State, u32> {
    let saved = decode_bytes(raw)?;
    let head = if raw.get(36..40) == Some(MAGIC) {
        HEAD
    } else if raw.get(36..40) == Some(ANCHORED_MAGIC) {
        ANCHORED_HEAD
    } else {
        let mut s = serde_json::from_slice::<JsonObject<State>>(
            saved.get(OWNER_KEY_BYTES..).ok_or(MALFORMED)?,
        )
        .map_err(|_| MALFORMED)?
        .0;
        s.legacy_had_daughters = !s.daughters.is_empty();
        return Ok(s);
    };
    let mut r = Read(raw.get(40..head).ok_or(MALFORMED)?);
    let owner = r.address()?;
    if raw.get(4..36) != Some(owner.account_id.as_slice()) {
        return Err(MALFORMED);
    }
    let code_store = r.address()?;
    let code_locked = r.flag()?;
    let vector = if head == HEAD {
        r.option::<VECTOR>()?.map(|v| v.to_vec())
    } else {
        Some(r.option::<ANCHORED_VECTOR>()?.ok_or(MALFORMED)?.to_vec())
    };
    if let Some(v) = &vector {
        sandbox_records::sbc3::Vector::parse(v).map_err(|_| MALFORMED)?;
    }
    let serving = r.option::<40>()?.map(|b| {
        (
            b[..32].try_into().unwrap(),
            u64::from_le_bytes(b[32..].try_into().unwrap()),
        )
    });
    let orders = r.u64()?;
    let held = r.u128()?;
    let len = u32::from_le_bytes(r.take()?) as usize;
    let cold_end = head.checked_add(len).ok_or(MALFORMED)?;
    let tail = raw.get(cold_end..).ok_or(MALFORMED)?;
    if !r.0.is_empty() || tail.len() % ROW != 0 || raw.len() > MAX_INDEXED_STATE_BYTES {
        return Err(MALFORMED);
    }
    let Cold {
        hosting,
        admitted,
        daughter_releases,
    } = if load_metadata {
        serde_json::from_slice(raw.get(head..cold_end).ok_or(MALFORMED)?).map_err(|_| MALFORMED)?
    } else {
        Cold {
            hosting: vec![],
            admitted: vec![],
            daughter_releases: vec![],
        }
    };
    Ok(State {
        owner,
        code_store,
        code_locked,
        vector,
        daughter_releases,
        serving,
        daughters: vec![],
        hosting,
        orders,
        admitted,
        indexed: Some(Layout {
            head,
            cold_end,
            rewrite_metadata: load_metadata,
            held,
            selected: None,
        }),
        legacy_had_daughters: false,
    })
}
/// Only an ordinary order with no expired admissions removed can use this:
/// the complete metadata has already been decoded and validated, and neither
/// order variant changes it. Reuse its exact canonical persisted bytes.
pub(crate) fn preserve_cold_metadata(state: &mut State) {
    if let Some(layout) = state.indexed.as_mut() {
        layout.rewrite_metadata = false;
    }
}

pub(crate) fn select(raw: &[u8], state: &mut State, order: u64) -> Result<Option<usize>, u32> {
    let layout = state.indexed.as_mut().ok_or(MALFORMED)?;
    if layout.selected.is_some() || !state.daughters.is_empty() {
        return Err(MALFORMED);
    }
    let rows = raw.get(layout.cold_end..).ok_or(MALFORMED)?;
    let mut lo = 0;
    let mut hi = rows.len() / ROW;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let offset = mid * ROW;
        let row = &rows[offset..offset + ROW];
        let id = u64::from_le_bytes(row[..8].try_into().unwrap());
        match id.cmp(&order) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let d = decode_row(row)?;
                if d.done() {
                    return Err(MALFORMED);
                }
                let held = if d.held { d.price } else { 0 };
                layout.selected = Some((layout.cold_end + offset, held));
                state.daughters.push(d);
                return Ok(Some(0));
            }
        }
    }
    Ok(None)
}
fn amount(d: &Daughter) -> u128 {
    if d.held {
        d.price
    } else {
        0
    }
}
pub(crate) fn commit(
    input: &MessageInput<'_>,
    state: &State,
    reserved: usize,
) -> Result<MessageOutput, u32> {
    let raw = input.state;
    let Some(layout) = &state.indexed else {
        let cold = cold(state)?;
        let rows = state
            .daughters
            .iter()
            .map(encode_row)
            .collect::<Result<Vec<_>, _>>()?;
        let total = head_len(state)? + cold.len() + rows.len() * ROW;
        if total
            .checked_add(reserved)
            .is_none_or(|v| v > MAX_INDEXED_STATE_BYTES)
        {
            return Err(FULL);
        }
        let held = state
            .daughters
            .iter()
            .map(amount)
            .try_fold(0u128, u128::checked_add)
            .ok_or(MALFORMED)?;
        let mut data = header(state, held, cold.len(), total)?;
        data.extend(cold);
        for row in rows {
            data.extend(row)
        }
        let update = match input.required_state_output_mode {
            StateOutputMode::FullReplace => StateUpdate::FullReplace(data),
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(state_patches(raw, data)?),
        };
        return Ok(MessageOutput::success(update));
    };
    if state.daughters.len() > 1 {
        return Err(MALFORMED);
    }
    let mut held = layout.held;
    let change = if let Some((offset, old)) = layout.selected {
        held = held.checked_sub(old).ok_or(MALFORMED)?;
        let new = state
            .daughters
            .first()
            .map(encode_row)
            .transpose()?
            .unwrap_or_default();
        if let Some(d) = state.daughters.first() {
            held = held.checked_add(amount(d)).ok_or(MALFORMED)?;
        }
        Some((offset, ROW, new))
    } else if let Some(d) = state.daughters.first() {
        if d.order != state.orders {
            return Err(MALFORMED);
        }
        held = held.checked_add(amount(d)).ok_or(MALFORMED)?;
        Some((raw.len(), 0, encode_row(d)?))
    } else {
        None
    };
    let cold = if layout.rewrite_metadata {
        Some(cold(state)?)
    } else {
        None
    };
    let old_cold = &raw[layout.head..layout.cold_end];
    let new_cold = cold.as_deref().unwrap_or(old_cold);
    let total =
        raw.len() - old_cold.len() + new_cold.len() + change.as_ref().map_or(0, |x| x.2.len())
            - change.as_ref().map_or(0, |x| x.1);
    if total
        .checked_add(reserved)
        .is_none_or(|v| v > MAX_INDEXED_STATE_BYTES)
    {
        return Err(FULL);
    }
    let head = header(state, held, new_cold.len(), total)?;
    let mut b = common::patch::Builder::new();
    if head.len() != layout.head {
        return Err(MALFORMED);
    }
    b.region(0, &raw[..layout.head], &head);
    if layout.rewrite_metadata {
        b.region(layout.head, old_cold, new_cold)
    }
    if let Some((offset, len, new)) = change {
        b.region(offset, &raw[offset..offset + len], &new)
    }
    let patches = b.finish(raw).ok_or(FULL)?;
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(patches),
        StateOutputMode::FullReplace => {
            let mut out = Vec::with_capacity(total);
            let mut pos = 0;
            for p in patches {
                let off = p.offset as usize;
                out.extend_from_slice(&raw[pos..off]);
                out.extend(p.new_bytes);
                pos = off + p.old_len as usize;
            }
            out.extend_from_slice(&raw[pos..]);
            StateUpdate::FullReplace(out)
        }
    };
    Ok(MessageOutput::success(update))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn inspect_json(raw: &[u8]) -> Result<Vec<u8>, u32> {
    let mut state = decode(raw, true)?;
    if let Some(layout) = state.indexed.take() {
        let mut held = 0u128;
        let mut prev = 0;
        for row in raw[layout.cold_end..].as_chunks::<ROW>().0 {
            let d = decode_row(row)?;
            if d.order <= prev || d.order > state.orders || d.done() {
                return Err(MALFORMED);
            }
            prev = d.order;
            held = held.checked_add(amount(&d)).ok_or(MALFORMED)?;
            state.daughters.push(d);
        }
        if held != layout.held {
            return Err(MALFORMED);
        }
    }
    serde_json::to_vec(&state).map_err(|_| MALFORMED)
}

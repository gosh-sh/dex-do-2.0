//! Outstanding authenticated owner-Wallet notifications only. A receipt is
//! not a permanent approval of an old working key. It authorizes relay of the
//! exact previously verified signed answer and retires only on the terminal
//! recipient's authenticated acknowledgement.
use crate::{state::State, wire::ModuleWallet, BAD_ANSWER, MALFORMED, UNAUTHORIZED};
use avm_contract_sdk::MessageInput;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub id: [u8; 32],
    pub module_wallet: ModuleWallet,
    pub signing_key: [u8; 32],
    pub operator: [u8; 32],
    pub order: u64,
    pub module_generation: u64,
    pub kind: u8,
}

impl Receipt {
    pub const BYTES: usize = 32 + 32 + 8 + 32 + 32 + 8 + 8 + 1;
    pub fn from_bytes(raw: &[u8]) -> Result<Self, u32> {
        if raw.len() != Self::BYTES {
            return Err(MALFORMED);
        }
        let receipt = Self {
            id: raw[..32].try_into().map_err(|_| MALFORMED)?,
            module_wallet: ModuleWallet {
                wallet_id: raw[32..64].try_into().map_err(|_| MALFORMED)?,
                generation: u64::from_le_bytes(raw[64..72].try_into().map_err(|_| MALFORMED)?),
            },
            signing_key: raw[72..104].try_into().map_err(|_| MALFORMED)?,
            operator: raw[104..136].try_into().map_err(|_| MALFORMED)?,
            order: u64::from_le_bytes(raw[136..144].try_into().map_err(|_| MALFORMED)?),
            module_generation: u64::from_le_bytes(raw[144..152].try_into().map_err(|_| MALFORMED)?),
            kind: raw[152],
        };
        if receipt.id == [0; 32]
            || receipt.module_wallet.wallet_id == [0; 32]
            || receipt.module_wallet.generation == 0
            || receipt.signing_key == [0; 32]
            || receipt.operator == [0; 32]
            || !matches!(receipt.kind, 0 | 1)
        {
            return Err(MALFORMED);
        }
        Ok(receipt)
    }
    pub fn bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::BYTES);
        bytes.extend_from_slice(&self.id);
        bytes.extend_from_slice(&self.module_wallet.wallet_id);
        bytes.extend_from_slice(&self.module_wallet.generation.to_le_bytes());
        bytes.extend_from_slice(&self.signing_key);
        bytes.extend_from_slice(&self.operator);
        bytes.extend_from_slice(&self.order.to_le_bytes());
        bytes.extend_from_slice(&self.module_generation.to_le_bytes());
        bytes.push(self.kind);
        bytes
    }
}

pub fn terminal(input: &MessageInput<'_>) -> Result<avm_contract_sdk::MessageOutput, u32> {
    use avm_contract_sdk::{MessageOutput, StateOutputMode, StateUpdate};
    let caller = crate::caller(input)?;
    let body = input.message.body();
    if body.len() != tee_market_api::module_identity::TERMINAL_BODY_BYTES {
        return Err(MALFORMED);
    }
    let id: [u8; 32] = body[..32].try_into().map_err(|_| MALFORMED)?;
    let order = u64::from_le_bytes(body[32..40].try_into().map_err(|_| MALFORMED)?);
    let generation = u64::from_le_bytes(body[40..48].try_into().map_err(|_| MALFORMED)?);
    let kind = body[48];
    if !matches!(kind, 0 | 1) {
        return Err(MALFORMED);
    }

    // Validate the fixed native header and borrow only the canonical receipt
    // slice. This ordinary ACK does not decode cache/admissions/challenges.
    let raw = input.state;
    let encoded = crate::wire::bytes(raw)?;
    let version = encoded.get(32..36).ok_or(MALFORMED)?;
    let (store, _) = State::notification_context(raw)?;
    if store.dapp_id != input.destination.dapp_id || caller.dapp_id != store.dapp_id {
        return Err(UNAUTHORIZED);
    }
    if !matches!(version, b"TVS7" | b"TVS8") {
        return Ok(crate::unchanged(input));
    }
    let packages_len = if version == b"TVS8" {
        tee_market_api::k1::CONFIGURED_INIT_LEN
    } else {
        tee_market_api::k1::IDS_LEN
    };
    let packages = encoded.get(100..100 + packages_len).ok_or(MALFORMED)?;
    let count_at = 4 + 100 + packages_len + 1 + 4 + 4 + 8 + 8;
    let count = u32::from_le_bytes(
        raw.get(count_at..count_at + 4)
            .ok_or(MALFORMED)?
            .try_into()
            .map_err(|_| MALFORMED)?,
    ) as usize;
    if count == 0 {
        return Err(MALFORMED);
    }
    let start = count_at + 4;
    let end = start
        .checked_add(count.checked_mul(Receipt::BYTES).ok_or(MALFORMED)?)
        .ok_or(MALFORMED)?;
    let records = raw.get(start..end).ok_or(MALFORMED)?;
    let mut lo = 0usize;
    let mut hi = count;
    let mut found = None;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let at = mid * Receipt::BYTES;
        let key = &records[at..at + 32];
        match key.cmp(&id) {
            core::cmp::Ordering::Less => lo = mid + 1,
            core::cmp::Ordering::Greater => hi = mid,
            core::cmp::Ordering::Equal => {
                found = Some((
                    start + at,
                    Receipt::from_bytes(&records[at..at + Receipt::BYTES])?,
                ));
                break;
            }
        }
    }
    let Some((at, receipt)) = found else {
        return Ok(crate::unchanged(input));
    };
    if caller != crate::identity::order(packages, store.dapp_id, receipt.operator) {
        return Err(UNAUTHORIZED);
    }
    if receipt.order != order || receipt.module_generation != generation || receipt.kind != kind {
        return Err(BAD_ANSWER);
    }
    let removed = Receipt::BYTES + if count == 1 { 4 } else { 0 };
    let next_len = (raw.len() - removed - 4) as u32;
    let version_after = if version == b"TVS8" { b"TVS6" } else { b"TVS4" };
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => {
            let mut patch = common::patch::Builder::new();
            patch.replace(0, 4, &next_len.to_le_bytes());
            if count == 1 {
                patch.replace(36, 4, version_after);
                patch.replace(count_at, removed, &[]);
            } else {
                patch.replace(count_at, 4, &((count - 1) as u32).to_le_bytes());
                patch.replace(at, Receipt::BYTES, &[]);
            }
            StateUpdate::DataPatchList(patch.finish(raw).ok_or(crate::FULL)?)
        }
        StateOutputMode::FullReplace => {
            if raw.len() > 65_536 {
                return Err(MALFORMED);
            }
            let mut next = Vec::with_capacity(raw.len() - removed);
            next.extend_from_slice(&next_len.to_le_bytes());
            if count == 1 {
                next.extend_from_slice(&raw[4..36]);
                next.extend_from_slice(version_after);
                next.extend_from_slice(&raw[40..count_at]);
                next.extend_from_slice(&raw[count_at + removed..]);
            } else {
                next.extend_from_slice(&raw[4..count_at]);
                next.extend_from_slice(&((count - 1) as u32).to_le_bytes());
                next.extend_from_slice(&raw[count_at + 4..at]);
                next.extend_from_slice(&raw[at + Receipt::BYTES..]);
            }
            StateUpdate::FullReplace(next)
        }
    };
    Ok(MessageOutput::success(update))
}

#[derive(Clone, Copy)]
pub struct Notification {
    pub signing_key: [u8; 32],
    pub order: u64,
    pub module_generation: u64,
    pub kind: u8,
}

/// Only actual outbound daughter work creates a receipt. A historical replay
/// is bound to the exact original accepted receipt and cannot replace it.
pub fn remember(
    state: &mut State,
    registration: &crate::nitro::Registration,
    call: &crate::wire::DeploymentAnswer,
    digest: &[u8; 32],
    notification: Notification,
) -> Result<Option<[u8; 32]>, u32> {
    let Notification {
        signing_key,
        order,
        module_generation,
        kind,
    } = notification;
    let Some(identity) = registration.module_wallet else {
        return Ok(None);
    };
    if let Some((id, _, _)) = call.v2_relay {
        let receipt = state.module_receipts.get(&id)?.ok_or(BAD_ANSWER)?;
        if receipt.signing_key != signing_key
            || receipt.operator != registration.operator
            || receipt.order != order
            || receipt.module_generation != module_generation
            || receipt.kind != kind
        {
            return Err(BAD_ANSWER);
        }
        return Ok(Some(id));
    }
    let id = crate::nitro::answer_digest(state, registration, digest)?;
    let receipt = Receipt {
        id,
        module_wallet: identity,
        signing_key,
        operator: registration.operator,
        order,
        module_generation,
        kind,
    };
    state.module_receipts.insert(receipt)?;
    Ok(Some(id))
}

/// Checked-write sorted fixed records. Ordinary verifier calls borrow this
/// entire section; no per-receipt allocation or repeated full scan. An
/// ordinary answer can insert at most one record. Terminal ACK deletes by
/// the same fixed-size binary index directly against native bytes.
#[derive(Default)]
pub struct Receipts<'a> {
    records: &'a [u8],
    inserted: Option<(usize, Receipt)>,
}
impl<'a> Receipts<'a> {
    pub fn from_records(records: &'a [u8]) -> Result<Self, u32> {
        if records.is_empty() || !records.len().is_multiple_of(Receipt::BYTES) {
            return Err(MALFORMED);
        }
        Ok(Self {
            records,
            inserted: None,
        })
    }
    pub fn len(&self) -> usize {
        self.records.len() / Receipt::BYTES + usize::from(self.inserted.is_some())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn records(&self) -> &'a [u8] {
        self.records
    }
    pub fn insertion(&self) -> Option<(usize, Receipt)> {
        self.inserted
    }
    fn lookup(&self, id: &[u8; 32]) -> Result<core::result::Result<Receipt, usize>, u32> {
        let mut lo = 0usize;
        let mut hi = self.records.len() / Receipt::BYTES;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = mid * Receipt::BYTES;
            match self.records[at..at + 32].cmp(id) {
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
                core::cmp::Ordering::Equal => {
                    return Ok(Ok(Receipt::from_bytes(
                        &self.records[at..at + Receipt::BYTES],
                    )?))
                }
            }
        }
        Ok(Err(lo * Receipt::BYTES))
    }
    pub fn get(&self, id: &[u8; 32]) -> Result<Option<Receipt>, u32> {
        if let Some((_, receipt)) = self.inserted {
            if &receipt.id == id {
                return Ok(Some(receipt));
            }
        }
        Ok(self.lookup(id)?.ok())
    }
    pub fn insert(&mut self, receipt: Receipt) -> Result<(), u32> {
        match self.lookup(&receipt.id)? {
            Ok(held) if held == receipt => Ok(()),
            Ok(_) => Err(BAD_ANSWER),
            Err(at) if self.inserted.is_none() => {
                // Insertion is the only ordinary writer; validate the exact
                // record and preserve canonical byte ordering at this offset.
                Receipt::from_bytes(&receipt.bytes())?;
                self.inserted = Some((at, receipt));
                Ok(())
            }
            Err(_) => Err(MALFORMED),
        }
    }
}

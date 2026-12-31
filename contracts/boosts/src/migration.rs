use alloc::vec::Vec;
use avm_contract_sdk::{decode_event_fields, EventField, EventValue, MessageInput};
use common::crypto::verify_strict;
use tee_market_api::migration::{BoostsMigrationData, SignedBoostsMigration};
use tee_market_api::{
    event, k1, Address, Decode, DecodeError, Encode, PublicKey, Reader,
    BOOST_PUBLIC_KEY_EVENT_CLASS,
};

use super::*;

pub(super) const MARKER: &[u8; 4] = b"MIG1";
const RECORD_BYTES: usize =
    tee_market_api::migration::BOOSTS_MIGRATION_RENT_BYTES as usize - MARKER.len() - 32 - 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Migration {
    pub key: Option<PublicKey>,
    pub phase: Phase,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    AwaitingKey,
    AwaitingData,
    Pending(BoostsMigrationData),
    Active(BoostsMigrationData),
    Cancelled,
}

impl Migration {
    pub(super) fn pending(&self) -> bool {
        matches!(
            self.phase,
            Phase::AwaitingKey | Phase::AwaitingData | Phase::Pending(_)
        )
    }
}

impl Encode for Migration {
    fn encode(&self, out: &mut Vec<u8>) {
        self.key.unwrap_or([0; 32]).encode(out);
        let tag: u8 = match &self.phase {
            Phase::AwaitingData => 1,
            Phase::Pending(_) => 2,
            Phase::Active(_) => 3,
            Phase::Cancelled => 4,
            Phase::AwaitingKey => 5,
        };
        tag.encode(out);
        match &self.phase {
            Phase::Pending(data) | Phase::Active(data) => data.encode(out),
            _ => out.resize(out.len() + RECORD_BYTES, 0),
        }
    }
}

impl Decode for Migration {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let raw_key: PublicKey = r.get()?;
        let key = (raw_key != [0; 32]).then_some(raw_key);
        let phase = match r.get::<u8>()? {
            1 => Phase::AwaitingData,
            2 => Phase::Pending(r.get()?),
            3 => Phase::Active(r.get()?),
            4 => Phase::Cancelled,
            5 => Phase::AwaitingKey,
            _ => return Err(DecodeError::Invalid),
        };
        match (&phase, key) {
            (Phase::AwaitingKey, Some(_))
            | (Phase::AwaitingData | Phase::Pending(_) | Phase::Active(_), None) => {
                return Err(DecodeError::Invalid);
            }
            _ => {}
        }
        if matches!(
            phase,
            Phase::AwaitingKey | Phase::AwaitingData | Phase::Cancelled
        ) && r.bytes(RECORD_BYTES)?.iter().any(|byte| *byte != 0)
        {
            return Err(DecodeError::Invalid);
        }
        Ok(Self { key, phase })
    }
}

pub(super) fn initialize(input: &MessageInput<'_>, root: Address) -> Result<Option<Migration>> {
    match input.message.method_id() {
        0 => return Ok(None),
        method::INIT_WITH_MIGRATION => {}
        _ => return Err(status::MALFORMED),
    }
    let key = read_root_key(input, root);
    let phase = if key.is_some() {
        Phase::AwaitingData
    } else {
        Phase::AwaitingKey
    };
    Ok(Some(Migration { key, phase }))
}

fn read_root_key(input: &MessageInput<'_>, root: Address) -> Option<PublicKey> {
    let reads = input.internal_event_reads().ok()?;
    let [(read, events)] = reads.as_slice() else {
        return None;
    };
    if read.source != common::avm(root) || read.event_class != BOOST_PUBLIC_KEY_EVENT_CLASS {
        return None;
    }
    let newest = events.last()?;
    if newest.event_class != BOOST_PUBLIC_KEY_EVENT_CLASS
        || newest.event_name != event::ROOT_BOOST_PUBLIC_KEY
        || newest.topics != [root.0.as_slice()]
    {
        return None;
    }
    let fields = decode_event_fields(newest.fields_binary).ok()?;
    let [EventField {
        name,
        value: EventValue::Data(bytes),
    }] = fields.as_slice()
    else {
        return None;
    };
    let key = bytes.as_slice().try_into().ok()?;
    if name != "public_key"
        || !ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|key| !key.is_weak())
    {
        return None;
    }
    Some(key)
}

pub(super) fn apply(
    input: &MessageInput<'_>,
    out: &mut Out,
    s: &mut BoostsState,
    sender: Address,
    body: &[u8],
    nonce: Option<u64>,
) -> Result<()> {
    let migration = s
        .migration
        .as_mut()
        .filter(|m| m.pending())
        .ok_or(status::NOT_READY)?;
    let extra = input.message.extra();
    let held = amount_of(input.extra, NACKL_CURRENCY_ID);
    let me = addr(input.destination);
    match input.message.method_id() {
        method::BOOSTS_MIGRATION_CHECK_KEY => {
            if sender != s.wallet {
                return Err(status::UNAUTHORIZED);
            }
            common::shell_only(extra)?;
            empty_body(body)?;
            if migration.phase != Phase::AwaitingKey {
                return Ok(());
            }
            if let Some(key) = read_root_key(input, s.mining_root) {
                migration.key = Some(key);
                migration.phase = Phase::AwaitingData;
            }
            return Ok(());
        }
        method::BOOSTS_MIGRATION_SET => {
            common::shell_only(extra)?;
            let (Some(key), Phase::AwaitingData) = (&migration.key, &migration.phase) else {
                return Err(status::NOT_READY);
            };
            let signed: SignedBoostsMigration = args(body)?;
            let account = k1::account_id_from_init_hash(
                &signed.wallet_package_id,
                &s.mining_root.dapp_id(),
                &signed.wallet_key,
                &signed.wallet_init_hash,
            );
            if Address::new(account, account) != s.wallet
                || s.wallet_key.is_some_and(|known| known != signed.wallet_key)
                || !verify_strict(
                    key,
                    &signed.signing_bytes(s.mining_root, s.wallet, me),
                    &signed.signature,
                )
            {
                return Err(status::UNAUTHORIZED);
            }
            s.wallet_key = Some(signed.wallet_key);
            migration.phase = Phase::Pending(signed.data);
        }
        method::BOOSTS_MIGRATION_FUND => {
            if sender != s.wallet {
                return Err(status::UNAUTHORIZED);
            }
            empty_body(body)?;
            if extra
                .iter()
                .any(|c| ![NACKL_CURRENCY_ID, SHELL_CURRENCY_ID].contains(&c.currency_id))
                || amount_of(extra, NACKL_CURRENCY_ID) == 0
            {
                return Err(status::MALFORMED);
            }
        }
        method::BOOSTS_MIGRATION_CANCEL => {
            if sender != s.wallet {
                return Err(status::UNAUTHORIZED);
            }
            common::shell_only(extra)?;
            empty_body(body)?;
            migration.phase = Phase::Cancelled;
            // The constructor key and level-zero membership survive cancel.
            s.credited_through = now(input);
            owner_result(
                out,
                event::BOOSTS_MIGRATION_CANCELLED,
                me,
                vec![("held", EventValue::U128(held))],
                nonce,
            );
            return Ok(());
        }
        _ => return Err(status::MALFORMED),
    }
    let data = match &migration.phase {
        Phase::Pending(data) => Some(data),
        _ => None,
    };
    let Some(data) = data.filter(|data| held >= data.required_nackl) else {
        // Native balance includes this operation's deposit when present.
        // Only a valid record supplies the activation threshold.
        owner_result(
            out,
            event::BOOSTS_MIGRATION_PENDING,
            me,
            vec![
                ("has_record", EventValue::U64(u64::from(data.is_some()))),
                ("held", EventValue::U128(held)),
                (
                    "required",
                    EventValue::U128(data.map_or(0, |d| d.required_nackl)),
                ),
            ],
            nonce,
        );
        return Ok(());
    };
    let data = data.clone();
    // The signed amount is an activation threshold, not a cap on custody.
    let imported = held;
    migration.phase = Phase::Active(data.clone());
    if available(input, s) < keep(s) + MEMBERSHIP_ROUTE {
        return Err(status::NOT_COVERED);
    }
    s.locked = imported;
    s.balance = data.boost_count;
    s.level = data.level;
    s.credited_through = now(input);
    sync_level(input, out, s, true, 0, imported)?;
    owner_result(
        out,
        event::BOOSTS_MIGRATION_ACTIVATED,
        me,
        vec![
            ("boost_count", EventValue::U128(data.boost_count)),
            ("held", EventValue::U128(held)),
            ("level", EventValue::U64(data.level.into())),
            ("required", EventValue::U128(data.required_nackl)),
        ],
        nonce,
    );
    Ok(())
}

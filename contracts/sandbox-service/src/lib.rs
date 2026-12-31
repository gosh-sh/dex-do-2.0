//! The per-seller Sandbox service of GOSH Sandbox §§1, 4 and 5: the seller's
//! on-chain enable switch and configuration only. It holds no customer funds,
//! assigns no order and is not consulted by an order for matching.
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::{addr, respond, Out, Result};
#[cfg(test)]
use sandbox_records::sbc3::SERVICE_SALT as SALT;
use sandbox_records::sbc3::{
    ServiceIdentityInit, SERVICE_INIT_LEN as INIT_LEN, STABLE_SERVICE_SALT,
};
use sandbox_records::{Profile, Record, SandboxConfigure};
use tee_market_api::{method, status, Address};

pub const CONFIGURED: &str = "tee.sandbox.configured";
pub const SANDBOX_CONFIGURE: &str = "sandbox.configure";

/// AVM method ids: the first 8 bytes of BLAKE3 of the name, little-endian.
pub fn id(name: &str) -> u64 {
    let h = sandbox_records::crypto::blake3(name.as_bytes());
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// The service state: its init and the current configuration. A new service
/// is disabled with no configured profile; a publication keeps one zero byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub init: ServiceIdentityInit,
    pub config: Option<SandboxConfigure>,
}

pub const STATE_LEN: usize = INIT_LEN + 1 + 1 + 24 + 16 + 8;
pub const CONFIGURED_STATE_LEN: usize = STATE_LEN + 36;
const PUBLICATION: [u8; 1] = [0];

impl State {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(STATE_LEN);
        o.extend_from_slice(&self.init.to_bytes());
        let c = self.config.unwrap_or(SandboxConfigure {
            enabled: false,
            profile: Profile {
                vcpu: 0,
                ram_mib: 0,
                disk_mib: 0,
            },
            min_price_per_second: 0,
            slots: 0,
        });
        o.push(u8::from(self.config.is_some()));
        o.push(u8::from(c.enabled));
        for v in [c.profile.vcpu, c.profile.ram_mib, c.profile.disk_mib] {
            o.extend_from_slice(&v.to_le_bytes());
        }
        o.extend_from_slice(&c.min_price_per_second.to_le_bytes());
        o.extend_from_slice(&c.slots.to_le_bytes());
        o
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let init_len = b.len().checked_sub(STATE_LEN - INIT_LEN)?;
        let init = ServiceIdentityInit::parse(&b[..init_len]).ok()?;
        let r = &b[init_len..];
        let u64_at = |i: usize| Some(u64::from_le_bytes(r[i..i + 8].try_into().ok()?));
        let u128_at = |i: usize| Some(u128::from_le_bytes(r[i..i + 16].try_into().ok()?));
        let config = match r[0] {
            0 => None,
            _ => Some(SandboxConfigure {
                enabled: r[1] != 0,
                profile: Profile {
                    vcpu: u64_at(2)?,
                    ram_mib: u64_at(10)?,
                    disk_mib: u64_at(18)?,
                },
                min_price_per_second: u128_at(26)?,
                slots: u64_at(42)?,
            }),
        };
        Some(State { init, config })
    }
}

pub struct SandboxService;

impl Contract for SandboxService {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

/// Init (GOSH Sandbox §4, X2): the stable seller Wallet deploys its own
/// SVC2 service in its DApp, with the fixed owner_id and canonical init.
/// Empty init data is the inert K2 publication.
fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    initialize_mode(input, false)
}

// Old-state fixture construction is available only in the native unit suite.
fn initialize_mode(input: &MessageInput<'_>, _historical_fixture: bool) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    if deploy.init_data().is_empty() {
        return Ok(Out::new().finish_raw(PUBLICATION.to_vec()));
    }
    let init = ServiceIdentityInit::parse(deploy.init_data()).map_err(|_| status::MALFORMED)?;
    // The derived seller wallet configures the service (X2): the vector must derive it.
    init.seller_wallet().map_err(|_| status::MALFORMED)?;
    let me = init
        .address(&deploy.package_id())
        .map_err(|_| status::MALFORMED)?;
    if !deploy.ui_name().is_empty() {
        return Err(status::MALFORMED);
    }
    match init {
        ServiceIdentityInit::Legacy(v) => {
            #[cfg(not(test))]
            {
                let _ = v;
                return Err(status::MALFORMED);
            }
            #[cfg(test)]
            if !_historical_fixture {
                return Err(status::MALFORMED);
            }
            #[cfg(test)]
            if deploy.salt() != SALT {
                return Err(status::MALFORMED);
            }
            #[cfg(test)]
            if input.caller != Caller::External(v.seller_key)
                || deploy.owner_id() != v.seller_key
                || addr(input.destination).0 != me
            {
                return Err(status::UNAUTHORIZED);
            }
        }
        ServiceIdentityInit::Stable(v) => {
            if deploy.salt() != STABLE_SERVICE_SALT {
                return Err(status::MALFORMED);
            }
            let seller = Address(v.seller_wallet().map_err(|_| status::MALFORMED)?);
            if input.caller != Caller::Internal(common::avm(seller))
                || deploy.owner_id() != seller.account_id()
                || addr(input.destination).0 != me
            {
                return Err(status::UNAUTHORIZED);
            }
        }
    }
    let s = State { init, config: None };
    Ok(Out::new().finish_raw(s.to_bytes()))
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.is_deploy() || input.message.is_callback() {
        return Err(status::MALFORMED);
    }
    // The publication keeps nothing and refuses every call (K2).
    let mut s = State::from_bytes(input.state).ok_or(status::UNAUTHORIZED)?;
    let Caller::Internal(caller) = input.caller else {
        return Err(status::UNAUTHORIZED);
    };
    let body = input.message.body();
    let mut out = Out::new();
    match input.message.method_id() {
        method::RECEIVE => common::empty_json(body)?,
        m if m == id(SANDBOX_CONFIGURE) => configure(
            &mut s,
            addr(input.destination),
            addr(caller),
            body,
            &mut out,
        )?,
        _ => return Err(status::MALFORMED),
    }
    Ok(out.finish_raw(s.to_bytes()))
}

/// sandbox.configure (Interfaces §2, GOSH Sandbox §1): only the exact seller
/// wallet sets the whole configuration; emits `configured`.
fn configure(
    s: &mut State,
    me: Address,
    caller: Address,
    body: &[u8],
    out: &mut Out,
) -> Result<()> {
    let wallet = s.init.seller_wallet().map_err(|_| status::MALFORMED)?;
    if caller.0 != wallet {
        return Err(status::UNAUTHORIZED);
    }
    let raw = tee_market_api::codec::body_bytes(body).map_err(|_| status::MALFORMED)?;
    let c = SandboxConfigure::from_canonical(raw).map_err(|_| status::MALFORMED)?;
    s.config = Some(c);
    out.event(
        CONFIGURED,
        &[me],
        &[
            ("enabled", EventValue::U64(c.enabled.into())),
            (
                "min_price_per_second",
                EventValue::U128(c.min_price_per_second),
            ),
            ("profile", EventValue::Data(c.profile.to_canonical())),
            ("slots", EventValue::U64(c.slots)),
        ],
    );
    Ok(())
}

#[cfg(target_arch = "wasm32")]
avm_contract_sdk::export_message_contract!(SandboxService, arena_bytes = 1_048_576);

#[cfg(test)]
mod tests;

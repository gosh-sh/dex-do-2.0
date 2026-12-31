#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{vec, vec::Vec};
use avm_contract_sdk::*;
use common::{addr, amount_of, args, internal_caller, respond, Out, Result};
use tee_market_api::codec::Fixed;
use tee_market_api::{
    event, k1, method, status, Address, Decode, DecodeError, Encode, EpochLevelUpdate, LevelUpdate,
    NacklReply, Reader, RewardConfig, Shared, TapInput, TapReward, MAMABOARD_LEVELS,
    MAMABOARD_VECTOR_SIZE, MINER_REWARD_DELAY, MINING_DUR_TAP, NACKL_CURRENCY_ID,
    REWARD_EPOCH_BLOCKS, SHELL_CURRENCY_ID,
};

pub mod math;
#[cfg(test)]
mod math_oracle;
#[cfg(test)]
mod math_tests;
#[cfg(feature = "shellnet-hybrid")]
mod shellnet_hybrid;
pub mod vote;

// Set from the built immutable proposal artifact before packaging the root.
#[cfg(feature = "provider-eligibility-prototype")]
pub const MINING_VOTE_WASM_HASH: [u8; 32] =
    k1::hex32("cbd8b61d461415e81b04092b74b2d98a8c51ddb5fe576ca8269b37aaef2db017");
#[cfg(feature = "provider-eligibility-prototype")]
pub const MINING_VOTE_DESCRIPTOR_HASH: [u8; 32] =
    k1::hex32("49090523503be53ffed641ac768271c6605f8d00b8e19a4b55a5ad51e4dd0811");

#[cfg(not(feature = "provider-eligibility-prototype"))]
pub const MINING_VOTE_WASM_HASH: [u8; 32] =
    k1::hex32("7d700f90764761cd7a17a314ada9d8cec91f4cc51a52cc9c15ea4414123b9190");
#[cfg(not(feature = "provider-eligibility-prototype"))]
pub const MINING_VOTE_DESCRIPTOR_HASH: [u8; 32] =
    k1::hex32("49090523503be53ffed641ac768271c6605f8d00b8e19a4b55a5ad51e4dd0811");
pub fn mining_vote_code() -> tee_market_api::StreamCode {
    k1::child_code(&MINING_VOTE_WASM_HASH, &MINING_VOTE_DESCRIPTOR_HASH)
}

/// A build or host without the system mint cannot pay a reward.
pub const MINT_UNAVAILABLE: u32 = 2001;
const REWARD_FORWARDED: &str = "tee.mining_root.reward_forwarded";
const MAX_ACCOUNT_DATA_BYTES: usize = 4_194_304;
/// Mining root state with the catalog package in the K1 tuple.
const ROLE_CATALOG_MINING_ROOT: u8 = 12;
/// Role flag of a state that carries the vote section before the tail.
const ROLE_VOTES: u8 = 0x80;
/// Fresh provider-authority Root state marker.
#[cfg(feature = "provider-eligibility-prototype")]
const ROLE_PROVIDER_SHADOW: u8 = ROLE_CATALOG_MINING_ROOT | ROLE_VOTES | 0x40;
#[cfg(feature = "shellnet-hybrid")]
const ROLE_PROVIDER_ANCHORED: u8 = ROLE_PROVIDER_SHADOW | 0x10;
// Distinct semantic role versions: old all-ready records remain readable;
// an old executable must not interpret a pending snapshot as coefficients.
#[cfg(feature = "provider-eligibility-prototype")]
const ROLE_PROVIDER_PREP_SHADOW: u8 = 0xee;
#[cfg(feature = "shellnet-hybrid")]
const ROLE_PROVIDER_PREP_ANCHORED: u8 = 0xfe;
#[cfg(feature = "shellnet-hybrid")]
fn anchored_role(role: u8) -> bool {
    matches!(role, ROLE_PROVIDER_ANCHORED | ROLE_PROVIDER_PREP_ANCHORED)
}
#[cfg(feature = "provider-eligibility-prototype")]
fn prep_role(role: u8) -> bool {
    #[cfg(feature = "shellnet-hybrid")]
    if role == ROLE_PROVIDER_PREP_ANCHORED {
        return true;
    }
    role == ROLE_PROVIDER_PREP_SHADOW
}
#[cfg(feature = "provider-eligibility-prototype")]
fn provider_role(role: u8) -> bool {
    #[cfg(feature = "shellnet-hybrid")]
    if anchored_role(role) {
        return true;
    }
    matches!(role, ROLE_PROVIDER_SHADOW | ROLE_PROVIDER_PREP_SHADOW)
}
#[cfg(feature = "provider-eligibility-prototype")]
fn provider_mode(input: &MessageInput<'_>, _s: &State) -> bool {
    input.state.first().copied().is_some_and(provider_role)
}
/// A fresh Root uses provider eligibility enforced by its canonical Boosts
/// package. The caller must already be the canonical full Boosts address,
/// and the exact code/epoch must already pass the owner-approved code list.
/// The package identity survives approved upgrades; one fixed selected code
/// would wrongly discard work of every subsequent approved version.
fn uses_provider_authority(input: &MessageInput<'_>, s: &State) -> bool {
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        provider_mode(input, s)
    }
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    {
        let _ = (input, s);
        false
    }
}
fn root_role(role: u8) -> bool {
    if role == (ROLE_CATALOG_MINING_ROOT | ROLE_VOTES) {
        return true;
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    if provider_role(role) {
        return true;
    }
    false
}

/// Tap epoch records the root can hold. Records are created only for epochs
/// inside the TVM `MinerRewardDelay` window up to the current epoch (seven
/// epochs) and pruned five at a time, so the cap is never the binding limit
/// in normal operation; it bounds the state independently of the number of
/// sellers. A new record beyond it is refused with `full` before any change.
pub const MAX_TAP_EPOCHS: usize = 32;
const MAX_POPULATION_CUTS: usize = (MINER_REWARD_DELAY / REWARD_EPOCH_BLOCKS + 1) as usize;

/// Aggregate only: one frozen population per retained epoch, no seller list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopulationCut {
    pub epoch: u64,
    pub levels: [i64; MAMABOARD_LEVELS],
}

impl Encode for PopulationCut {
    fn encode(&self, out: &mut Vec<u8>) {
        self.epoch.encode(out);
        for count in self.levels {
            (count as u64).encode(out);
        }
    }
}

impl Decode for PopulationCut {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let epoch: u64 = r.get()?;
        if !epoch.is_multiple_of(REWARD_EPOCH_BLOCKS) {
            return Err(DecodeError::Invalid);
        }
        let mut levels = [0; MAMABOARD_LEVELS];
        for count in &mut levels {
            *count = r.get::<u64>()? as i64;
        }
        Ok(Self { epoch, levels })
    }
}

/// TVM `TapData` of one epoch: `basicReward` and the per-level `tapData`,
/// which is `uint64[]` there, so a level total never exceeds `u64::MAX`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapEpoch {
    pub epoch: u64,
    pub basic_reward: u128,
    pub taps: [u64; MAMABOARD_LEVELS],
    /// One immutable B array for every claim of this historical epoch.
    /// It is calculated from the saved population cut for this epoch.
    pub coefficients: [u64; MAMABOARD_VECTOR_SIZE],
}
impl TapEpoch {
    // All padded levels have zero-width intervals in the original formula;
    // this reserved final slot is necessarily zero in a canonical ready B.
    const PENDING: u64 = u64::MAX;
    fn pending(&self) -> bool {
        self.coefficients[MAMABOARD_VECTOR_SIZE - 1] == Self::PENDING
    }
    fn pending_levels(&self) -> core::result::Result<[i64; MAMABOARD_LEVELS], DecodeError> {
        if !self.pending()
            || self.coefficients[MAMABOARD_LEVELS..MAMABOARD_VECTOR_SIZE - 1]
                .iter()
                .any(|&v| v != 0)
        {
            return Err(DecodeError::Invalid);
        }
        let mut levels = [0; MAMABOARD_LEVELS];
        for (dst, &v) in levels.iter_mut().zip(&self.coefficients) {
            *dst = i64::try_from(v).map_err(|_| DecodeError::Invalid)?;
        }
        Ok(levels)
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    fn pending_from_cut(s: &State, cut: &PopulationCut) -> Result<Self> {
        const _: () = assert!(MAMABOARD_LEVELS < MAMABOARD_VECTOR_SIZE);
        let mut snapshot = [0; MAMABOARD_VECTOR_SIZE];
        for (dst, &level) in snapshot.iter_mut().zip(&cut.levels) {
            *dst = level.max(0) as u64;
        }
        snapshot[MAMABOARD_VECTOR_SIZE - 1] = Self::PENDING;
        Ok(Self {
            epoch: cut.epoch,
            basic_reward: basic_reward(s)?,
            taps: [0; MAMABOARD_LEVELS],
            coefficients: snapshot,
        })
    }
    fn prepare(&mut self) -> Result<()> {
        if self.pending() {
            let levels = self.pending_levels().map_err(|_| status::MALFORMED)?;
            self.coefficients.copy_from_slice(&coefficients(&levels));
        }
        Ok(())
    }
}
impl Encode for TapEpoch {
    fn encode(&self, o: &mut Vec<u8>) {
        self.epoch.encode(o);
        self.basic_reward.encode(o);
        for x in self.taps {
            x.encode(o)
        }
        for b in self.coefficients {
            b.encode(o)
        }
    }
}
impl Decode for TapEpoch {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let epoch = r.get()?;
        let basic_reward = r.get()?;
        let mut taps = [0; MAMABOARD_LEVELS];
        for x in &mut taps {
            *x = r.get()?
        }
        let mut coefficients = [0; MAMABOARD_VECTOR_SIZE];
        for b in &mut coefficients {
            *b = r.get()?;
        }
        Ok(Self {
            epoch,
            basic_reward,
            taps,
            coefficients,
        })
    }
}

/// The per-level member counts are fixed-size and the tap history is capped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub total_locked: u128,
    /// Immutable factory selected at deployment, retained across Root upgrades.
    pub vote_code: tee_market_api::StreamCode,
    pub shared: Shared,
    #[cfg(feature = "provider-eligibility-prototype")]
    prep_mode: bool,
    /// K4: once selected code is locked, upgrades are refused forever.
    pub code_locked: bool,
    /// Absent until the GOSH multisig installs the transferred TVM parameters.
    pub reward_configured: bool,
    /// Reward parameters; ignored while `reward_configured` is false.
    pub reward: RewardConfig,
    /// Retained nonzero TVM adjustment cap, only during a schedule pause.
    pub paused_reward_cap: Option<u128>,
    /// TVM `_epochStart`: the newest epoch seen by `get_tap`.
    pub epoch_start: u64,
    pub taps: Vec<TapEpoch>,
    /// Members per mamaboard level. Each Boosts sends every move once; the
    /// signed counts make the result independent of delivery order.
    pub levels: [i64; MAMABOARD_LEVELS],
    pub votes: vote::Votes,
    /// Retained aggregate cuts; no per-member history.
    pub population: Vec<PopulationCut>,
    /// A retained Root keeps the original address preimage forever.
    #[cfg(feature = "shellnet-hybrid")]
    market_anchor: Option<shellnet_hybrid::MarketAnchor>,
}

impl Encode for State {
    fn encode(&self, out: &mut Vec<u8>) {
        let role = ROLE_CATALOG_MINING_ROOT | ROLE_VOTES;
        let original_ids = &self.shared.ids;
        #[cfg(feature = "shellnet-hybrid")]
        let (role, original_ids) = self
            .market_anchor
            .as_ref()
            .map_or((role, original_ids), |a| {
                (ROLE_PROVIDER_ANCHORED, &a.original_ids)
            });
        #[cfg(feature = "provider-eligibility-prototype")]
        let role = if self.prep_mode {
            #[cfg(feature = "shellnet-hybrid")]
            if anchored_role(role) {
                ROLE_PROVIDER_PREP_ANCHORED
            } else {
                ROLE_PROVIDER_PREP_SHADOW
            }
            #[cfg(not(feature = "shellnet-hybrid"))]
            {
                ROLE_PROVIDER_PREP_SHADOW
            }
        } else {
            role
        };
        let ids = k1::ids_bytes(original_ids);
        role.encode(out);
        self.shared.gosh.encode(out);
        out.extend_from_slice(&ids);
        self.code_locked.encode(out);
        self.reward.encode(out);
        self.epoch_start.encode(out);
        (self.taps.len() as u16).encode(out);
        for t in &self.taps {
            t.encode(out);
        }
        for x in self.levels {
            (x as u64).encode(out);
        }
        let votes = self.votes.to_bytes();
        (votes.len() as u32).encode(out);
        out.extend_from_slice(&votes);
        out.extend_from_slice(b"FACT");
        self.vote_code.encode(out);
        out.extend_from_slice(b"LOCK");
        self.total_locked.encode(out);
        out.extend_from_slice(b"RCFG");
        self.reward_configured.encode(out);
        out.extend_from_slice(b"PCUT");
        (self.population.len() as u8).encode(out);
        for cut in &self.population {
            cut.encode(out);
        }
        if let Some(cap) = self.paused_reward_cap {
            out.extend_from_slice(b"RPSE");
            cap.encode(out);
        }
        #[cfg(feature = "shellnet-hybrid")]
        if let Some(anchor) = &self.market_anchor {
            anchor.encode_tail(&self.shared, out);
        }
    }
}

impl Decode for State {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let role: u8 = r.get()?;
        if !root_role(role) {
            return Err(DecodeError::Invalid);
        }
        let gosh = r.get()?;
        let ids_wire = r.bytes(k1::IDS_LEN)?;
        let ids = k1::ids_of(ids_wire).ok_or(DecodeError::Invalid)?;
        let shared = k1::shared(&gosh, &ids);
        let code_locked = r.get()?;
        let reward: RewardConfig = r.get()?;
        let epoch_start = r.get()?;
        let n: u16 = r.get()?;
        if usize::from(n) > MAX_TAP_EPOCHS {
            return Err(DecodeError::Invalid);
        }
        let mut taps = Vec::with_capacity(n.into());
        for _ in 0..n {
            let tap: TapEpoch = r.get()?;
            if tap.pending() {
                #[cfg(feature = "provider-eligibility-prototype")]
                if !prep_role(role) || tap.pending_levels().is_err() {
                    return Err(DecodeError::Invalid);
                }
                #[cfg(not(feature = "provider-eligibility-prototype"))]
                return Err(DecodeError::Invalid);
            }
            taps.push(tap);
        }
        let mut levels = [0; MAMABOARD_LEVELS];
        for y in &mut levels {
            *y = r.get::<u64>()? as i64
        }
        let n: u32 = r.get()?;
        let votes = vote::Votes::from_bytes(r.bytes(n as usize)?)?;
        if r.bytes(4)? != b"FACT" {
            return Err(DecodeError::Invalid);
        }
        let vote_code = r.get()?;
        if r.bytes(4)? != b"LOCK" {
            return Err(DecodeError::Invalid);
        }
        let total_locked = r.get()?;
        if r.bytes(4)? != b"RCFG" {
            return Err(DecodeError::Invalid);
        }
        let reward_configured: bool = r.get()?;
        let population = if r.peek(4) == Some(b"PCUT".as_slice()) {
            r.bytes(4)?;
            let n = usize::from(r.get::<u8>()?);
            if n > MAX_POPULATION_CUTS {
                return Err(DecodeError::Invalid);
            }
            let mut cuts: Vec<PopulationCut> = Vec::with_capacity(n);
            for _ in 0..n {
                let cut: PopulationCut = r.get()?;
                if cuts
                    .last()
                    .is_some_and(|p| p.epoch.checked_add(REWARD_EPOCH_BLOCKS) != Some(cut.epoch))
                {
                    return Err(DecodeError::Invalid);
                }
                cuts.push(cut);
            }
            cuts
        } else {
            return Err(DecodeError::Invalid);
        };
        let paused_reward_cap = if r.peek(4) == Some(b"RPSE".as_slice()) {
            r.bytes(4)?;
            let cap: u128 = r.get()?;
            if cap == 0 || !reward_configured || reward.reward_adjustment != 0 {
                return Err(DecodeError::Invalid);
            }
            Some(cap)
        } else {
            None
        };
        #[cfg(feature = "shellnet-hybrid")]
        let (shared, market_anchor) = if anchored_role(role) {
            let (active, archive) = shellnet_hybrid::MarketAnchor::decode_tail(
                &gosh,
                &ids,
                ids_wire,
                r.bytes(shellnet_hybrid::ANCHOR_LEN)?,
            )?;
            if epoch_start < archive.old_epoch_start
                || votes.proposals().map_err(|_| DecodeError::Invalid)?.next_id
                    < archive.old_next_id
            {
                return Err(DecodeError::Invalid);
            }
            (active, Some(archive))
        } else {
            (shared, None)
        };
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(Self {
            total_locked,
            vote_code,
            shared,
            #[cfg(feature = "provider-eligibility-prototype")]
            prep_mode: prep_role(role),
            code_locked,
            reward_configured,
            reward,
            paused_reward_cap,
            epoch_start,
            taps,
            levels,
            votes,
            population,
            #[cfg(feature = "shellnet-hybrid")]
            market_anchor,
        })
    }
}

impl State {
    pub fn from_bytes(bytes: &[u8]) -> core::result::Result<Self, DecodeError> {
        <Self as Decode>::from_bytes(bytes)
    }
}

fn skip_root_prefix(r: &mut Reader<'_>) -> core::result::Result<bool, DecodeError> {
    if !root_role(r.get::<u8>()?) {
        return Err(DecodeError::Invalid);
    }
    r.bytes(<tee_market_api::Hash as Fixed>::LEN + k1::IDS_LEN)?;
    Ok(true)
}

pub struct MiningRoot;
impl Contract for MiningRoot {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }
    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let (output, minted) = run(&input);
        if minted > 0 {
            return MessageOutput::failure(MINT_UNAVAILABLE);
        }
        output
    }
}

/// B §5: the root is the NACKL system minter. A reward is minted in the
/// message that computes it and forwarded with it to the Boosts.
#[cfg(feature = "system-mint")]
impl avm_contract_sdk::MintContract for MiningRoot {
    fn process_mint_message(input: MessageInput<'_>) -> (MessageOutput, Vec<CurrencyAmount>) {
        let (output, minted) = run(&input);
        let mints = if minted > 0 {
            vec![CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: minted,
            }]
        } else {
            Vec::new()
        };
        (output, mints)
    }
}

/// The output and the NACKL it mints; nothing is minted unless it succeeds.
fn run(input: &MessageInput<'_>) -> (MessageOutput, u128) {
    let mut minted = 0;
    let mut output = respond(input, process(input, &mut minted));
    if output.status_code != 0 {
        minted = 0;
    } else {
        // Existing ordinary credit may roll a due Boosts claim. Read the
        // same canonical Root's bounded immutable preparation proofs at the
        // recipient; absence simply retains its conservative fallback.
        for (index, send) in output.outbound_intents.iter().enumerate() {
            if matches!(
                send.method_id,
                method::BOOSTS_NACKL | method::BOOSTS_IDLE_CREDIT
            ) {
                output.outbound_event_reads.push(EventReadEntry {
                    outbound_index: index as u32,
                    reads: vec![InternalEventReadRequest {
                        source: input.destination,
                        event_class: tee_market_api::ROOT_EPOCH_PREPARED_CLASS,
                    }],
                });
            }
        }
    }
    (output, minted)
}

/// One immutable readiness proof for actual committed pending→ready rows.
/// Missing or evicted internal ring records must never be treated as ready.
fn prepared_event(out: &mut Out, me: Address, epochs: &[u64]) {
    debug_assert!(
        !epochs.is_empty() && epochs.len() <= 2 && epochs.windows(2).all(|p| p[0] < p[1])
    );
    let mut data = Vec::with_capacity(epochs.len() * 8);
    for &epoch in epochs {
        epoch.encode(&mut data);
    }
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::ROOT_EPOCH_PREPARED_CLASS,
        event_name: event::ROOT_EPOCH_PREPARED.into(),
        topics: vec![me.0.to_vec()],
        fields_binary: common::event_fields(&[("epochs", EventValue::Data(data))]),
    });
}

/// Every root event's only topic is the root's own address.
fn reward_event(out: &mut Out, me: Address, r: &RewardConfig) {
    out.event(
        event::ROOT_REWARD,
        &[me],
        &[
            ("calc_reward_num", EventValue::U64(r.calc_reward_num.into())),
            (
                "min_reward_period",
                EventValue::U64(r.min_reward_period.into()),
            ),
            ("network_start", EventValue::U64(r.network_start.into())),
            ("reward_adjustment", EventValue::U128(r.reward_adjustment)),
            (
                "reward_last_time",
                EventValue::U64(r.reward_last_time.into()),
            ),
            ("reward_period", EventValue::U64(r.reward_period.into())),
            ("reward_sum", EventValue::U128(r.reward_sum)),
        ],
    );
}

fn epoch_event(out: &mut Out, me: Address, e: &TapEpoch, created: bool) {
    epoch_event_values(out, me, e.epoch, e.basic_reward, created)
}
fn epoch_event_values(out: &mut Out, me: Address, epoch: u64, basic_reward: u128, created: bool) {
    out.event(
        event::ROOT_EPOCH,
        &[me],
        &[
            ("basic_reward", EventValue::U128(basic_reward)),
            ("created", EventValue::U64(created.into())),
            ("epoch", EventValue::U64(epoch)),
        ],
    );
}

pub(crate) fn block_time(input: &MessageInput<'_>) -> u32 {
    input.context.block_time
}

#[cfg(feature = "provider-eligibility-prototype")]
fn total_locked_event(out: &mut Out, root: Address, locked: u128) {
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::ROOT_TOTAL_LOCKED_CLASS,
        event_name: event::ROOT_TOTAL_LOCKED.into(),
        topics: vec![root.0.to_vec()],
        fields_binary: common::event_fields(&[("total_locked", EventValue::U128(locked))]),
    });
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let d = input.deploy().map_err(|_| status::MALFORMED)?;
    // K1: init `ids`, owner `gosh`; an external deploy is the unused copy.
    let raw = d.init_data();
    // The retained Root is not a new account. Its alternate active market
    // must be activated on the original address, never by anchored Init.
    if raw.len() != k1::IDS_LEN {
        return Err(status::MALFORMED);
    }
    let shared = common::k1::shared(raw, d.owner_id()).ok_or(status::MALFORMED)?;
    common::deployed_by_dapp_root(input)?;
    // Zerostate does not know the final TVM emission parameters.
    // These wire slots are inert until an authenticated set_params.
    let reward = RewardConfig::genesis(0);
    let mut out = Out::new();
    let vote_code = mining_vote_code();
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
        event_name: tee_market_api::event::ROOT_VOTE_FACTORY.into(),
        topics: alloc::vec![addr(input.destination).0.to_vec()],
        fields_binary: common::event_fields(&[(
            "package",
            EventValue::Data(vote_code.package_id.to_vec()),
        )]),
    });
    let state = State {
        total_locked: 0,
        vote_code,
        shared,
        #[cfg(feature = "provider-eligibility-prototype")]
        prep_mode: false,
        code_locked: false,
        reward_configured: false,
        reward,
        paused_reward_cap: None,
        epoch_start: current_epoch(input.context.block_seq_no.into()),
        taps: Vec::new(),
        levels: [0; MAMABOARD_LEVELS],
        population: Vec::new(),
        votes: vote::Votes::default(),
        #[cfg(feature = "shellnet-hybrid")]
        market_anchor: None,
    };
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        total_locked_event(&mut out, addr(input.destination), state.total_locked);
        let mut raw = state.to_bytes();
        raw[0] = ROLE_PROVIDER_SHADOW;
        raw.extend(provider_journal::initial_footer());
        Ok(out.finish_raw(raw))
    }
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    Ok(out.finish(&state))
}

pub(crate) fn canonical_boosts(s: &State, sender: Address, key: &[u8; 32]) -> bool {
    #[cfg(feature = "shellnet-hybrid")]
    if s.market_anchor.is_some() {
        // Wallet and catalog use identical active Shared constructor bytes.
        // Keep their exact K1 package/owner/salt preimages and the retained
        // Root address; reuse only the identical init hash within this call.
        let m = &s.shared;
        let h = tee_market_api::blake3::hash(&k1::shared_init(m));
        let wallet = k1::account_id_from_init_hash(&m.ids.packages.wallet, &m.gosh, key, &h);
        let catalog = k1::account_id_from_init_hash(
            &m.ids.packages.mamaboard_catalog,
            &m.gosh,
            k1::CATALOG_SALT,
            &h,
        );
        let mut init = [0; 128];
        init[..64].copy_from_slice(&k1::mining_root(m).0);
        init[64..].copy_from_slice(&Address::new(m.gosh, catalog).0);
        let boost = k1::account_id(&m.ids.packages.boosts, &wallet, k1::BOOSTS_SALT, &init);
        return sender == Address::new(wallet, boost);
    }
    let wallet = k1::wallet(&s.shared, key);
    sender == k1::boosts(&s.shared, &wallet)
}

pub(crate) fn current_epoch(seq: u64) -> u64 {
    seq - seq % REWARD_EPOCH_BLOCKS
}

/// `calcbmmvrewardadj` for the mobile-verifier branch. When the minted sum is
/// above the emission schedule (`math::adjustment` returns `None`) the TVM
/// node, built with `overflow-checks`, aborts the call; by the owner's rule
/// (21.11.2026) the AVM root instead pauses the effective adjustment at 0:
/// no NACKL for epochs created with it. The prior cap must survive the pause.
pub fn reward_adjustment(sum: u128, period: u128, prev: u128, t: u128) -> u128 {
    math::adjustment(sum, period, prev, t).unwrap_or(0)
}

/// TVM `ensureBalance` → `calcRewardAdjustment`. Arithmetic is widened to
/// `u64` (TVM `uint32` would abort the root instead of overflowing); a period
/// that no longer fits `u32` saturates.
pub fn ensure_balance(r: &mut RewardConfig, paused_cap: &mut Option<u128>, now: u32) -> bool {
    let due = u64::from(r.reward_last_time) + u64::from(r.min_reward_period) < u64::from(now);
    if !due && r.calc_reward_num != 0 {
        return false;
    }
    let num = u64::from(r.calc_reward_num);
    let period = (u64::from(r.reward_period) * num + u64::from(now))
        .saturating_sub(u64::from(r.reward_last_time))
        / (num + 1);
    r.reward_period = u32::try_from(period).unwrap_or(u32::MAX);
    r.reward_last_time = now;
    r.calc_reward_num = r.calc_reward_num.saturating_add(1);
    let cap = paused_cap.unwrap_or(r.reward_adjustment);
    // These inputs are u32, widened to u128. The checked arithmetic in
    // adjustment cannot fail except for an emission-schedule overshoot.
    match math::adjustment(
        r.reward_sum,
        r.reward_period.into(),
        cap,
        now.saturating_sub(r.network_start).into(),
    ) {
        Some(next) => {
            r.reward_adjustment = next;
            // A paused calculation can be under schedule but still round to
            // zero. Keep its nonzero cap until there is a positive adjustment.
            // An ordinary calculation has no retained cap to preserve.
            if next != 0 {
                *paused_cap = None;
            }
        }
        None => {
            r.reward_adjustment = 0;
            *paused_cap = (cap != 0).then_some(cap);
        }
    }
    true
}

fn ensure(s: &mut State, out: &mut Out, input: &MessageInput<'_>) {
    if ensure_balance(&mut s.reward, &mut s.paused_reward_cap, block_time(input)) {
        reward_event(out, addr(input.destination), &s.reward);
    }
}

/// TVM `_reward_adjustment * MINING_DUR_TAP` in `uint128`, which throws on
/// overflow: the tap that would create the record is refused with `full`.
fn basic_reward(s: &State) -> Result<u128> {
    s.reward
        .reward_adjustment
        .checked_mul(MINING_DUR_TAP)
        .ok_or(status::FULL)
}

/// TVM getTap: at most five records outside the `MinerRewardDelay` window are
/// deleted, only on the first tap of a newer epoch.
fn prune(s: &mut State, out: &mut Out, me: Address) {
    for _ in 0..5 {
        let Some(i) = s
            .taps
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| t.epoch)
            .map(|(i, _)| i)
        else {
            break;
        };
        if s.taps[i].epoch + MINER_REWARD_DELAY >= s.epoch_start {
            break;
        }
        let gone = s.taps.remove(i);
        epoch_event(out, me, &gone, false);
    }
}

/// Advance before mutating the aggregate. All crossed, retained boundaries
/// have the same counts because no membership transition occurred between
/// them.
fn advance_population(s: &mut State, cur: u64) -> Result<()> {
    let start = match s.population.last() {
        Some(last) if last.epoch > cur => return Err(status::MALFORMED),
        Some(last) => last
            .epoch
            .checked_add(REWARD_EPOCH_BLOCKS)
            .ok_or(status::FULL)?,
        None => s.epoch_start.min(cur),
    };
    let oldest = cur.saturating_sub(MINER_REWARD_DELAY);
    let cuts = &mut s.population;
    cuts.retain(|cut| cut.epoch >= oldest);
    for epoch in (start.max(oldest)..=cur).step_by(REWARD_EPOCH_BLOCKS as usize) {
        cuts.push(PopulationCut {
            epoch,
            levels: s.levels,
        });
    }
    Ok(())
}

fn create(s: &mut State, out: &mut Out, me: Address, epoch: u64) -> Result<usize> {
    if s.taps.len() >= MAX_TAP_EPOCHS {
        return Err(status::FULL);
    }
    let cut = s
        .population
        .iter()
        .find(|cut| cut.epoch == epoch)
        .ok_or(status::CLOSED)?;
    let e = make_tap(s, cut)?;
    epoch_event(out, me, &e, true);
    s.taps.push(e);
    Ok(s.taps.len() - 1)
}

fn make_tap(s: &State, cut: &PopulationCut) -> Result<TapEpoch> {
    let mut b = [0; MAMABOARD_VECTOR_SIZE];
    b.copy_from_slice(&coefficients(&cut.levels));
    Ok(TapEpoch {
        epoch: cut.epoch,
        basic_reward: basic_reward(s)?,
        taps: [0; MAMABOARD_LEVELS],
        coefficients: b,
    })
}

fn root_tap(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    if !s.reward_configured {
        return Err(status::NOT_READY);
    }
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let x: TapInput = args(input.message.body())?;
    root_tap_decoded(s, out, input, sender, x)
}

fn root_tap_decoded(
    s: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    sender: Address,
    x: TapInput,
) -> Result<()> {
    if !root_tap_gate(s, out, input, sender, &x)? {
        return Ok(());
    }
    let cur = current_epoch(input.context.block_seq_no.into());
    let me = addr(input.destination);
    advance_population(s, cur)?;
    if s.epoch_start < cur {
        s.epoch_start = cur;
        prune(s, out, me);
        if !s.taps.iter().any(|e| e.epoch == cur) {
            create(s, out, me, cur)?;
        }
    }
    let i = match s.taps.iter().position(|e| e.epoch == x.epoch) {
        Some(i) => i,
        // A record that the window would prune at once is never created.
        None if x.epoch + MINER_REWARD_DELAY < s.epoch_start => return Err(status::CLOSED),
        None => create(s, out, me, x.epoch)?,
    };
    // TVM `tapData[mbiCur] += tap` is `uint64`: a total above `u64::MAX`
    // (or an amount that does not fit `uint64`) is refused with `full`.
    let t = &mut s.taps[i].taps[x.level as usize];
    *t = add_tap(*t, x.amount)?;
    tap_event(out, me, sender, &x);
    Ok(())
}

fn root_tap_gate(
    s: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    sender: Address,
    x: &TapInput,
) -> Result<bool> {
    if !canonical_boosts(s, sender, &x.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    let cur = current_epoch(input.context.block_seq_no.into());
    if x.level as usize >= MAMABOARD_LEVELS
        || x.amount == 0
        || !x.epoch.is_multiple_of(REWARD_EPOCH_BLOCKS)
        || x.epoch > cur
    {
        return Err(status::MALFORMED);
    }
    ensure(s, out, input);
    let me = addr(input.destination);
    // B §5: only work of an accepted Boosts code enters the denominator.
    if !s.votes.accepts(&x.code, x.epoch) {
        outdated(out, input, sender, x.amount, &x.code, x.epoch);
        return Ok(false);
    }
    // B §5: only work of a provider eligible for its epoch enters the denominator.
    if !uses_provider_authority(input, s) && !s.votes.eligible(&x.provider, x.epoch) {
        out.event(
            event::ROOT_INELIGIBLE,
            &[me],
            &[
                ("amount", EventValue::U128(x.amount)),
                ("endpoint", EventValue::Data(x.provider.to_vec())),
                ("epoch", EventValue::U64(x.epoch)),
            ],
        );
        return Ok(false);
    }
    Ok(true)
}

fn add_tap(tap: u64, amount: u128) -> Result<u64> {
    u64::try_from(amount)
        .ok()
        .and_then(|a| tap.checked_add(a))
        .ok_or(status::FULL)
}

fn tap_event(out: &mut Out, me: Address, sender: Address, x: &TapInput) {
    out.event(
        event::ROOT_TAP,
        &[me],
        &[
            ("amount", EventValue::U128(x.amount)),
            ("boosts", EventValue::Address(common::avm(sender))),
            ("epoch", EventValue::U64(x.epoch)),
            ("level", EventValue::U64(x.level.into())),
        ],
    );
}

fn root_level(
    s: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    x: LevelUpdate,
) -> Result<()> {
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    if !canonical_boosts(s, sender, &x.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    let previous_locked = s.total_locked;
    s.total_locked = s
        .total_locked
        .checked_sub(x.unlocked)
        .and_then(|amount| amount.checked_add(x.imported))
        .ok_or(status::MALFORMED)?;
    advance_population(s, current_epoch(input.context.block_seq_no.into()))?;
    let (old, new) = (usize::from(x.old_level), usize::from(x.new_level));
    if x.join && old != 0 {
        return Err(status::MALFORMED);
    }
    // Only the two typed levels can change (a join has old == 0).
    // Preserve the original ascending ROOT_COUNTS event order exactly.
    let first = old.min(new);
    let last = old.max(new);
    let before = [(first, s.levels[first]), (last, s.levels[last])];
    if x.join {
        s.levels[0] = s.levels[0].checked_add(1).ok_or(status::FULL)?;
    }
    if old != new {
        s.levels[old] = s.levels[old].checked_sub(1).ok_or(status::FULL)?;
        s.levels[new] = s.levels[new].checked_add(1).ok_or(status::FULL)?;
    }
    out.event(
        event::ROOT_LEVEL,
        &[addr(input.destination)],
        &[
            ("boosts", EventValue::Address(common::avm(sender))),
            ("join", EventValue::U64(x.join.into())),
            ("new_level", EventValue::U64(new as u64)),
            ("old_level", EventValue::U64(old as u64)),
        ],
    );
    for (level, was) in before.into_iter().take(if first == last { 1 } else { 2 }) {
        let count = s.levels[level];
        if was != count {
            out.event(
                event::ROOT_COUNTS,
                &[addr(input.destination)],
                &[
                    ("count", EventValue::U64(count.unsigned_abs())),
                    ("level", EventValue::U64(level as u64)),
                    ("negative", EventValue::U64((count < 0).into())),
                ],
            );
        }
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    if uses_provider_authority(input, s) && previous_locked != s.total_locked {
        total_locked_event(out, addr(input.destination), s.total_locked);
    }
    Ok(())
}

fn set_boost_public_key(out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    common::from_dapp_root(input)?;
    common::shell_only(input.message.extra())?;
    let key: tee_market_api::PublicKey = args(input.message.body())?;
    if !ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|key| !key.is_weak()) {
        return Err(status::MALFORMED);
    }
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::BOOST_PUBLIC_KEY_EVENT_CLASS,
        event_name: event::ROOT_BOOST_PUBLIC_KEY.into(),
        topics: vec![addr(input.destination).0.to_vec()],
        fields_binary: common::event_fields(&[("public_key", EventValue::Data(key.to_vec()))]),
    });
    Ok(())
}

/// TVM `CALCMINERREWARD` for one portion, with the `compute_rmv`
/// denominator `d` of the epoch computed once per claim (`math::denominator`
/// over the 200 coefficients and the epoch's level totals zero-padded to 200).
/// As in the reference, `rpc` and `tap` are narrowed with `as u64` and the
/// level is clamped to the last coefficient; `None` where the node panics on
/// an `i128` overflow. The result is the reference `rmv as u128`.
pub fn share(rpc: u128, tap: u128, b: &[u64], level: u8, d: i128) -> Option<u128> {
    math::rmv(rpc as u64 as i128, tap as u64 as i128, b, level.into(), d).map(|x| x as u128)
}

/// Cache the original narrowed rpc×B for adjacent portions of one level.
/// B>0 makes the complete product at least the original first intermediate
/// rpc×tap. A checked unsigned product followed by its signed range check is
/// therefore identical to both original signed checks. B==0 retains the
/// original ordering: rpc×tap can overflow even though the next factor is 0.
struct CachedShare {
    level: u8,
    factor: Option<u128>,
}
impl CachedShare {
    fn new() -> Self {
        Self {
            level: u8::MAX,
            factor: None,
        }
    }

    fn compute(&mut self, rpc: u128, tap: u128, b: &[u64], level: u8, d: i128) -> Option<u128> {
        if d == 0 {
            return Some(0);
        }
        if self.level != level {
            self.level = level;
            let coefficient = b[usize::from(level)];
            // Both factors are u64, so the exact product always fits u128.
            self.factor =
                (coefficient != 0).then(|| u128::from(rpc as u64) * u128::from(coefficient));
        }
        if let Some(factor) = self.factor {
            let numerator = factor.checked_mul(u128::from(tap as u64))?;
            i128::try_from(numerator).ok()?;
            // Positive denominator from checked nonnegative accumulation.
            Some(numerator / d as u128)
        } else {
            share(rpc, tap, b, level, d)
        }
    }
}

/// The epoch's level totals as the TVM `tapData` vector of
/// `MAMABOARD_VECTOR_SIZE` entries.
pub fn tap_vector(taps: &[u64; MAMABOARD_LEVELS]) -> Vec<u64> {
    let mut v = vec![0; MAMABOARD_VECTOR_SIZE];
    v[..MAMABOARD_LEVELS].copy_from_slice(taps);
    v
}

pub fn coefficients(levels: &[i64]) -> Vec<u64> {
    let mut counts = vec![0; MAMABOARD_VECTOR_SIZE];
    for (count, &members) in counts.iter_mut().zip(levels) {
        *count = members.max(0) as u64;
    }
    math::build_bclst(&math::to_umbnlst(&counts))
}

/// The native compact claim body is already an ordered array of work rows.
/// Borrow it rather than allocate/copy one Tap (including repeated epoch and
/// provider) per row. Historical unflagged messages retain their exact decoder.
enum ClaimRows<'a> {
    Compact(&'a [[u8; TapReward::COMPACT_ROW_LEN]]),
    Legacy(Vec<tee_market_api::Tap>),
}
struct RootClaim<'a> {
    epoch: u64,
    wallet_key: [u8; 32],
    code: [u8; 32],
    rows: ClaimRows<'a>,
}
struct ClaimPortion<'a> {
    epoch: u64,
    level: u8,
    amount: u128,
    provider: &'a [u8; 32],
}
impl<'a> RootClaim<'a> {
    fn decode(body: &'a [u8]) -> Result<Self> {
        let payload = tee_market_api::codec::body_bytes(body).map_err(|_| status::MALFORMED)?;
        let mut r = Reader::new(payload);
        let epoch: u64 = r.get().map_err(|_| status::MALFORMED)?;
        let wallet_key = r.get().map_err(|_| status::MALFORMED)?;
        let wire_count: u16 = r.get().map_err(|_| status::MALFORMED)?;
        if wire_count & TapReward::COMPACT_V1 == 0 {
            let old: TapReward = args(body)?;
            return Ok(Self {
                epoch: old.epoch,
                wallet_key: old.wallet_key,
                code: old.code,
                rows: ClaimRows::Legacy(old.portions),
            });
        }
        let count = usize::from(wire_count & !TapReward::COMPACT_V1);
        if count == 0
            || count > tee_market_api::MAX_CLAIM_PORTIONS
            || !epoch.is_multiple_of(REWARD_EPOCH_BLOCKS)
            || r.remaining() != count * TapReward::COMPACT_ROW_LEN + 32
        {
            return Err(status::MALFORMED);
        }
        let bytes = r
            .bytes(count * TapReward::COMPACT_ROW_LEN)
            .map_err(|_| status::MALFORMED)?;
        let (rows, tail) = bytes.as_chunks::<{ TapReward::COMPACT_ROW_LEN }>();
        debug_assert!(tail.is_empty());
        // Validate every row before authorization/business checks, as the
        // previous compact decoder did, while borrowing original bytes.
        if rows.iter().any(|row| {
            usize::from(row[0]) >= MAMABOARD_LEVELS
                || u128::from_le_bytes(row[1..17].try_into().unwrap()) == 0
        }) {
            return Err(status::MALFORMED);
        }
        let code = r.get().map_err(|_| status::MALFORMED)?;
        Ok(Self {
            epoch,
            wallet_key,
            code,
            rows: ClaimRows::Compact(rows),
        })
    }
    fn len(&self) -> usize {
        match &self.rows {
            ClaimRows::Compact(rows) => rows.len(),
            ClaimRows::Legacy(rows) => rows.len(),
        }
    }
    fn mixed_epoch(&self) -> bool {
        match &self.rows {
            ClaimRows::Compact(_) => false,
            ClaimRows::Legacy(rows) => rows.iter().any(|p| p.epoch != self.epoch),
        }
    }
    fn portions(&self) -> impl ExactSizeIterator<Item = ClaimPortion<'_>> + '_ {
        (0..self.len()).map(move |i| match &self.rows {
            ClaimRows::Compact(rows) => {
                let r = &rows[i];
                ClaimPortion {
                    epoch: self.epoch,
                    level: r[0],
                    amount: u128::from_le_bytes(r[1..17].try_into().unwrap()),
                    provider: r[17..49].try_into().unwrap(),
                }
            }
            ClaimRows::Legacy(rows) => {
                let p = &rows[i];
                ClaimPortion {
                    epoch: p.epoch,
                    level: p.level,
                    amount: p.amount,
                    provider: &p.provider,
                }
            }
        })
    }
}

fn root_tap_reward(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<u128> {
    if !s.reward_configured {
        return Err(status::NOT_READY);
    }
    let sender = internal_caller(input, status::UNAUTHORIZED)?;
    let r = RootClaim::decode(input.message.body())?;
    root_tap_reward_decoded(s, out, input, sender, r)
}

fn root_tap_reward_decoded(
    s: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    sender: Address,
    r: RootClaim<'_>,
) -> Result<u128> {
    if !canonical_boosts(s, sender, &r.wallet_key) {
        return Err(status::UNAUTHORIZED);
    }
    if r.mixed_epoch() {
        return Err(status::MALFORMED);
    }
    // B §5: portions recorded by a Boosts code the root no longer accepts
    // (or by mixed codes) earn nothing; the Boosts has already dropped them.
    if !s.votes.accepts(&r.code, r.epoch) {
        let work = r.portions().fold(0u128, |a, p| a.saturating_add(p.amount));
        outdated(out, input, sender, work, &r.code, r.epoch);
        return Ok(0);
    }
    ensure(s, out, input);
    // The fresh canonical Boosts already gated the provider. Legacy Root
    // fixtures retain the original eligibility checks for each portion.
    let verified = uses_provider_authority(input, s);
    // TVM `tapReward`: without the epoch's history nothing else happens;
    // Boosts has already deleted the work and expects no answer.
    let Some(e) = s.taps.iter_mut().find(|e| e.epoch == r.epoch) else {
        return Ok(0);
    };
    // A native claim may arrive before the ordinary self maintenance.
    // Compute the same frozen B synchronously and settle this very call
    // using its present tap totals and original emission update order.
    let was_pending = e.pending();
    e.prepare()?;
    if was_pending {
        prepared_event(out, addr(input.destination), &[e.epoch]);
    }
    // `b` and the tap vector both have `MAMABOARD_VECTOR_SIZE` entries, so
    // the reference's "lists of different length → 0" branch is unreachable.
    // An `i128` overflow anywhere (where the TVM node panics) refuses the whole
    // request with `full`: no payment, no event, no state change.
    // Every claim uses the epoch's original shared population, even after
    // later purchases, resets or withdrawals change the global member counts.
    let b = &e.coefficients;
    // Padded levels are zero; checked additions of zero cannot change the denominator.
    let d = math::denominator(&b[..MAMABOARD_LEVELS], &e.taps).ok_or(status::FULL)?;
    // Per level: (portions, work, sum of per-portion floors).
    let mut per = [(0u64, 0u128, 0u128); MAMABOARD_LEVELS];
    let mut reward = 0u128;
    if let (true, ClaimRows::Compact(rows)) = (verified, &r.rows) {
        // Every compact row was validated before the actual canonical Boosts
        // authority check. Its provider has already been gated by Boosts; the
        // hot path reads only its level and amount, in their original order.
        let mut cached = CachedShare::new();
        for row in *rows {
            let level = row[0];
            let amount = u128::from_le_bytes(row[1..17].try_into().unwrap());
            let x = cached
                .compute(e.basic_reward, amount, b, level, d)
                .ok_or(status::FULL)?;
            let l = &mut per[usize::from(level)];
            l.0 += 1;
            l.1 = l.1.saturating_add(amount);
            l.2 = l.2.checked_add(x).ok_or(status::FULL)?;
        }
        // Rewards are nonnegative. Checked summation of the exact checked
        // per-level subtotals has the same overflow and total as adding each
        // individual floor again; no intermediate effects are committed.
        reward = per
            .iter()
            .try_fold(0u128, |sum, l| sum.checked_add(l.2))
            .ok_or(status::FULL)?;
    } else {
        for p in r
            .portions()
            .filter(|p| verified || s.votes.eligible(p.provider, p.epoch))
        {
            let x = share(e.basic_reward, p.amount, b, p.level, d).ok_or(status::FULL)?;
            let l = &mut per[usize::from(p.level)];
            l.0 += 1;
            l.1 = l.1.saturating_add(p.amount);
            l.2 = l.2.checked_add(x).ok_or(status::FULL)?;
            reward = reward.checked_add(x).ok_or(status::FULL)?;
        }
    }
    if reward > 0 {
        if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < REPLY_ROUTE {
            return Err(status::NOT_COVERED);
        }
        forward(input, out, sender, reward);
    }
    for (level, (n, work, amount)) in per.iter().enumerate() {
        if *n > 0 {
            // Fixed schema: all nine fields occupy exactly 257 bytes, one
            // byte beyond the generic field encoder's initial capacity256.
            // Build the same canonical field body without growing/copying it
            // or allocating EventValue wrappers for each level.
            let mut fields = Vec::with_capacity(257);
            fields.extend_from_slice(&[9, 0, 0, 0]);
            fn field(dst: &mut Vec<u8>, name: &str, kind: u8, value: &[u8]) {
                dst.extend_from_slice(&(name.len() as u16).to_le_bytes());
                dst.push(kind);
                dst.extend_from_slice(&(value.len() as u16).to_le_bytes());
                dst.extend_from_slice(name.as_bytes());
                dst.extend_from_slice(value);
            }
            field(&mut fields, "B", 2, &b[level].to_le_bytes());
            field(&mut fields, "D", 4, &(d as u128).to_le_bytes());
            field(&mut fields, "amount", 4, &amount.to_le_bytes());
            field(
                &mut fields,
                "basic_reward",
                4,
                &e.basic_reward.to_le_bytes(),
            );
            field(&mut fields, "boosts", 8, &sender.0);
            field(&mut fields, "epoch", 2, &r.epoch.to_le_bytes());
            field(&mut fields, "level", 2, &(level as u64).to_le_bytes());
            field(&mut fields, "portions", 2, &n.to_le_bytes());
            field(&mut fields, "work", 4, &work.to_le_bytes());
            debug_assert_eq!(fields.len(), 257);
            out.events.push(EventIntent {
                input_index: 0,
                kind: EventKind::External,
                event_class: common::EVENT_CLASS,
                event_name: event::ROOT_SHARE.into(),
                topics: vec![addr(input.destination).0.to_vec()],
                fields_binary: fields,
            });
        }
    }
    // TVM `_reward_sum += reward` in `uint128` throws on overflow.
    s.total_locked = s.total_locked.checked_add(reward).ok_or(status::FULL)?;
    s.reward.reward_sum = s
        .reward
        .reward_sum
        .checked_add(reward)
        .ok_or(status::FULL)?;
    out.event(
        event::ROOT_PAID,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(reward)),
            ("boosts", EventValue::Address(common::avm(sender))),
            ("epoch", EventValue::U64(r.epoch)),
            ("portions", EventValue::U64(r.len() as u64)),
            ("reward_sum", EventValue::U128(s.reward.reward_sum)),
        ],
    );
    #[cfg(feature = "provider-eligibility-prototype")]
    if verified && reward != 0 {
        total_locked_event(out, addr(input.destination), s.total_locked);
    }
    Ok(reward)
}

/// B §5: a Boosts message whose code the root does not accept.
pub(crate) fn outdated(
    out: &mut Out,
    input: &MessageInput<'_>,
    boosts: Address,
    amount: u128,
    code: &[u8; 32],
    epoch: u64,
) {
    out.event(
        event::ROOT_OUTDATED,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("boosts", EventValue::Address(common::avm(boosts))),
            ("code", EventValue::Data(code.to_vec())),
            ("epoch", EventValue::U64(epoch)),
        ],
    );
}

fn set_boosts_codes(s: &mut State, out: &mut Out, input: &MessageInput<'_>) -> Result<()> {
    common::from_dapp_root(input)?;
    let codes: Vec<[u8; 32]> = args(input.message.body())?;
    set_boosts_codes_list(s, out, input, codes)
}

fn set_boosts_codes_list(
    s: &mut State,
    out: &mut Out,
    input: &MessageInput<'_>,
    codes: Vec<[u8; 32]>,
) -> Result<()> {
    if codes.is_empty()
        || codes.len() > tee_market_api::MAX_BOOSTS_CODES
        || codes.contains(&[0; 32])
        || codes.contains(&tee_market_api::MIXED_BOOSTS_CODE)
        || (codes.len() == 2 && codes[0] == codes[1])
    {
        return Err(status::MALFORMED);
    }
    // A newly listed code counts from the next epoch and from now, so work
    // refused while it was unlisted is not paid when it is listed.
    let from_epoch = current_epoch(input.context.block_seq_no.into()) + REWARD_EPOCH_BLOCKS;
    let from_time = block_time(input);
    let accepted: Vec<_> = codes
        .iter()
        .map(|c| {
            s.votes.boosts_code(c).copied().unwrap_or(vote::BoostsCode {
                code: *c,
                from_epoch,
                from_time,
            })
        })
        .collect();
    out.event(
        event::ROOT_BOOSTS_CODES,
        &[addr(input.destination)],
        &[("codes", EventValue::Data(codes.concat()))],
    );
    #[cfg(feature = "provider-eligibility-prototype")]
    {
        use tee_market_api::provider_code_approval::{Approval, Snapshot, EVENT_CLASS, EVENT_NAME};
        // Publish the exact current governance list, not a new time rule.
        // Retained entries keep their original epoch/time; re-admission
        // resets them through the existing Root transition above. The
        // default external event/state and all fees remain unchanged.
        let snapshot = Snapshot {
            approvals: accepted
                .iter()
                .map(|c| Approval {
                    code: c.code,
                    from_epoch: c.from_epoch,
                    from_time: c.from_time,
                })
                .collect(),
        };
        let root = addr(input.destination);
        out.events.push(EventIntent {
            input_index: 0,
            kind: EventKind::Internal,
            event_class: EVENT_CLASS,
            event_name: EVENT_NAME.into(),
            topics: vec![root.0.to_vec()],
            fields_binary: common::event_fields(&[(
                "approvals",
                EventValue::Data(snapshot.to_bytes()),
            )]),
        });
    }
    s.votes.boosts_codes = accepted;
    Ok(())
}

/// SHELL a message must carry for each plain send the root makes in answer:
/// the full cross-DApp route, even inside one DApp, plus the root's fee, so
/// the system root never pays a reply from its own balance and each call
/// leaves it slightly ahead (owner 2026-12-09). The root asks for no
/// callback on anything it sends, so no callback fee is charged.
pub(crate) const REPLY_ROUTE: u128 = tee_market_api::ROOT_CREDIT_REPLY_FUNDING;

/// A call the root does not answer still leaves `ROOT_FEE` in it.
fn fee(input: &MessageInput<'_>) -> Result<()> {
    common::shell_only(input.message.extra())?;
    if amount_of(input.message.extra(), SHELL_CURRENCY_ID) < tee_market_api::ROOT_FEE {
        return Err(status::NOT_COVERED);
    }
    Ok(())
}

/// The reward carries only its amount. Boosts credits the attached currency
/// and records the reply fields in its event. B §5: it is sent once, without
/// a callback; a Boosts that refuses it (frozen, unfunded) forfeits it, and
/// the NACKL the runtime returns stays in the root's balance unattributed.
fn forward(input: &MessageInput<'_>, out: &mut Out, to: Address, amount: u128) {
    let reply = NacklReply {
        epoch: 0,
        portions: 0,
    };
    out.send_with_fuel(
        to,
        method::BOOSTS_NACKL,
        vec![CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount,
        }],
        reply.to_body(),
        tee_market_api::BOOSTS_NACKL_FUEL,
    );
    out.event(
        REWARD_FORWARDED,
        &[addr(input.destination)],
        &[
            ("amount", EventValue::U128(amount)),
            ("boosts", EventValue::Address(common::avm(to))),
        ],
    );
}

fn unchanged_state(input: &MessageInput<'_>) -> StateUpdate {
    match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
    }
}

/// Witness only the known, length-delimited vote section. Unknown future or
/// private tails never become a prerequisite for receive/callback/K4 upgrade.
fn witnessed_vote_section(input: &MessageInput<'_>) -> Option<(usize, Vec<u8>)> {
    fn section(
        input: &MessageInput<'_>,
    ) -> core::result::Result<Option<(usize, Vec<u8>)>, DecodeError> {
        let mut r = Reader::new(input.state);
        if !skip_root_prefix(&mut r)? {
            return Ok(None);
        }
        r.get::<bool>()?;
        r.get::<RewardConfig>()?;
        r.get::<u64>()?;
        let n = usize::from(r.get::<u16>()?);
        if n > MAX_TAP_EPOCHS {
            return Err(DecodeError::Invalid);
        }
        let epoch_bytes = 8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE;
        r.bytes(n * epoch_bytes + 8 * MAMABOARD_LEVELS)?;
        let len = r.get::<u32>()? as usize;
        let offset = input.state.len() - r.remaining();
        let bytes = r.bytes(len)?;
        // An empty listed vector has no witness to update. The remaining
        // proposal/code bytes would be preserved by either a successful
        // decode/re-encode or the existing unknown-section fallback.
        if bytes.get(..4) == Some(&[0; 4]) {
            return Ok(None);
        }
        let mut votes = vote::Votes::from_bytes(bytes)?;
        votes.witness(input.context.block_seq_no.into(), block_time(input));
        let next = votes.to_bytes();
        if next.len() != len || next == bytes {
            return Ok(None);
        }
        Ok(Some((offset, next)))
    }
    section(input).ok().flatten()
}

fn witness_replace(input: &MessageInput<'_>, offset: usize, votes: &[u8]) -> StateUpdate {
    let mut next = input.state.to_vec();
    next[offset..offset + votes.len()].copy_from_slice(votes);
    StateUpdate::FullReplace(next)
}

fn witnessed_state(input: &MessageInput<'_>) -> StateUpdate {
    match witnessed_vote_section(input) {
        Some((offset, votes)) => witness_replace(input, offset, &votes),
        None => unchanged_state(input),
    }
}

/// The root sends nothing with a callback any more (B §5, owner 2026-12-09:
/// rewards and vote returns go once, and a receiver that refuses forfeits
/// them). A callback still arriving for a message of an earlier build
/// changes no reward or custody accounting; any returned value stays in the
/// root unattributed. The successful Root message can still witness a known
/// eligibility window's chain time.
fn reward_callback(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if !matches!(input.caller, Caller::Internal(_)) {
        return Err(status::MALFORMED);
    }
    Ok(Out::new().finish_update(witnessed_state(input)))
}

/// `avm.code_upgrade`, checked against the state prefix only, so that an
/// upgrade never depends on decoding the rest of the state.
fn code_upgrade(
    input: &MessageInput<'_>,
    state_update: fn(&MessageInput<'_>) -> StateUpdate,
) -> Result<MessageOutput> {
    let mut r = Reader::new(input.state);
    skip_root_prefix(&mut r).map_err(|_| status::MALFORMED)?;
    let locked = r.get::<bool>().map_err(|_| status::MALFORMED)?;
    authorized_code_upgrade(input, locked, state_update)
}

fn authorized_code_upgrade(
    input: &MessageInput<'_>,
    locked: bool,
    state_update: fn(&MessageInput<'_>) -> StateUpdate,
) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if locked {
        return Err(status::UNAUTHORIZED);
    }
    common::from_dapp_root(input)?;
    let body = input.message.body();
    if body.len() != 72 || &body[..4] != b"ACUG" || body[68..] != [0; 4] {
        return Err(status::MALFORMED);
    }
    let target_selected_code_id = body[4..36].try_into().map_err(|_| status::MALFORMED)?;
    let expected_code_hash = body[36..68].try_into().map_err(|_| status::MALFORMED)?;
    if target_selected_code_id == [0; 32]
        || target_selected_code_id == input.selected_code_id
        || expected_code_hash == [0; 32]
    {
        return Err(status::MALFORMED);
    }
    let mut output = Out::new().finish_update(state_update(input));
    let intent = CodeUpgradeIntent {
        target_selected_code_id,
        expected_code_hash,
    };
    output.code_upgrade_intent = Some(intent.clone());
    output.event_intents.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: u64::from_le_bytes(
            tee_market_api::blake3::hash(b"tee.code.selected")[..8]
                .try_into()
                .unwrap(),
        ),
        event_name: "tee.code.selected".into(),
        topics: vec![
            input.destination.dapp_id.to_vec(),
            input.destination.account_id.to_vec(),
        ],
        fields_binary: common::event_fields(&[
            ("code_hash", EventValue::Data(expected_code_hash.to_vec())),
            (
                "selected_code_id",
                EventValue::Data(target_selected_code_id.to_vec()),
            ),
        ]),
    });
    Ok(output)
}

/// K4: only the GOSH multisig can permanently stop code upgrades. A repeated
/// lock is idempotent and emits no second event.
fn lock_code(input: &MessageInput<'_>, state: &mut State, out: &mut Out) -> Result<()> {
    if internal_caller(input, status::UNAUTHORIZED)? != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    common::empty_json(input.message.body())?;
    if !state.code_locked {
        state.code_locked = true;
        out.event(
            "tee.code.locked",
            &[addr(input.destination)],
            &[(
                "selected_code_id",
                EventValue::Data(input.selected_code_id.to_vec()),
            )],
        );
    }
    Ok(())
}

fn process(input: &MessageInput<'_>, minted: &mut u128) -> Result<MessageOutput> {
    #[cfg(feature = "shellnet-hybrid")]
    if shellnet_hybrid::is_old_unactivated(input.state) {
        return shellnet_hybrid::process(input);
    }
    #[cfg(feature = "provider-eligibility-prototype")]
    if input.state.first().copied().is_some_and(provider_role) {
        return provider_journal::shadow_process(input, minted);
    }
    process_legacy(input, minted)
}

fn process_legacy(input: &MessageInput<'_>, minted: &mut u128) -> Result<MessageOutput> {
    if input.message.is_deploy() || input.state.len() > MAX_ACCOUNT_DATA_BYTES {
        return Err(status::MALFORMED);
    }
    if input.message.is_callback() {
        return reward_callback(input);
    }
    let m = input.message.method_id();
    if m == method::CODE_UPGRADE {
        return code_upgrade(input, witnessed_state);
    }
    if m == method::RECEIVE {
        common::shell_only(input.message.extra())?;
        common::empty_json(input.message.body())?;
        return Ok(Out::new().finish_update(witnessed_state(input)));
    }
    let mut s = State::from_bytes(input.state).map_err(|_| status::MALFORMED)?;
    #[cfg(feature = "provider-eligibility-prototype")]
    if provider_mode(input, &s) {
        if matches!(m, method::ROOT_IDLE | method::ROOT_ELIGIBILITY_LIST) {
            return Err(status::NOT_READY);
        }
    } else {
        s.votes
            .witness(input.context.block_seq_no.into(), block_time(input));
    }
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    s.votes
        .witness(input.context.block_seq_no.into(), block_time(input));
    let mut out = Out::new();
    match m {
        method::ROOT_VOTE_FUNDS => {
            let sender = internal_caller(input, status::UNAUTHORIZED)?;
            if sender.dapp_id() != input.destination.dapp_id {
                return Err(status::UNAUTHORIZED);
            }
            common::empty_body(input.message.body())?;
        }
        method::LOCK_CODE => {
            common::shell_only(input.message.extra())?;
            lock_code(input, &mut s, &mut out)?;
        }
        method::ROOT_GET_TAP => {
            fee(input)?;
            root_tap(&mut s, &mut out, input)?;
        }
        method::ROOT_INITIAL_JOIN => {
            fee(input)?;
            if input.message.has_callback_request() {
                return Err(status::MALFORMED);
            }
            // Init cannot request a native callback. Fund the one ordinary
            // confirmation in addition to the existing shared Root tariff.
            if amount_of(input.message.extra(), SHELL_CURRENCY_ID)
                < tee_market_api::ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE
                || amount_of(input.extra, SHELL_CURRENCY_ID) < tee_market_api::BOOSTS_INIT_ROUTE
            {
                return Err(status::NOT_COVERED);
            }
            let wallet_key: [u8; 32] = args(input.message.body())?;
            let sender = internal_caller(input, status::UNAUTHORIZED)?;
            root_level(
                &mut s,
                &mut out,
                input,
                LevelUpdate {
                    wallet_key,
                    join: true,
                    old_level: 0,
                    new_level: 0,
                    unlocked: 0,
                    imported: 0,
                },
            )?;
            let effective = current_epoch(input.context.block_seq_no.into())
                .checked_add(REWARD_EPOCH_BLOCKS)
                .ok_or(status::FULL)?;
            out.send_with_fuel(
                sender,
                method::BOOSTS_INITIAL_JOINED,
                Vec::new(),
                (effective, 0u8).to_body(),
                tee_market_api::BOOSTS_INIT_FUEL,
            );
        }
        method::ROOT_LEVEL_TRANSITION => {
            fee(input)?;
            internal_caller(input, status::UNAUTHORIZED)?;
            // Every current Boosts uses the tagged epoch transition and
            // receives its effective epoch through the native result route.
            let EpochLevelUpdate(x) = args(input.message.body())?;
            if !input.message.has_callback_request() {
                return Err(status::MALFORMED);
            }
            root_level(&mut s, &mut out, input, x)?;
            let effective = current_epoch(input.context.block_seq_no.into())
                .checked_add(REWARD_EPOCH_BLOCKS)
                .ok_or(status::FULL)?;
            let mut output = out.finish(&s);
            output.callback_result_body = (effective, x.new_level).to_body();
            return Ok(output);
        }
        method::ROOT_TAP_REWARD => {
            fee(input)?;
            *minted = root_tap_reward(&mut s, &mut out, input)?;
        }
        method::ROOT_SET_PARAMS => {
            common::shell_only(input.message.extra())?;
            common::from_dapp_root(input)?;
            // TVM `setConfig` plus the network start; no recalculation here.
            s.reward = args(input.message.body())?;
            s.paused_reward_cap = None;
            s.reward_configured = true;
            reward_event(&mut out, addr(input.destination), &s.reward);
            out.events.push(EventIntent {
                input_index: 0,
                kind: EventKind::Internal,
                event_class: tee_market_api::ROOT_REWARD_READY_CLASS,
                event_name: event::ROOT_REWARD_READY.into(),
                topics: vec![addr(input.destination).0.to_vec()],
                fields_binary: common::event_fields(&[("configured", EventValue::U64(1))]),
            });
            // Zerostate construction may not have run Init. Publish the
            // actual current baseline on authorized reward configuration.
            #[cfg(feature = "provider-eligibility-prototype")]
            if provider_mode(input, &s) {
                total_locked_event(&mut out, addr(input.destination), s.total_locked);
            }
        }
        method::SET_BOOST_PUBLIC_KEY | method::ROOT_SET_BOOST_PUBLIC_KEY => {
            set_boost_public_key(&mut out, input)?;
        }
        method::ROOT_PROPOSE => {
            let code = s.vote_code;
            vote::propose(&mut s, &mut out, input, &code)?;
        }
        method::ROOT_VOTE_POPULATION => {
            let result = vote::population(&s, input)?;
            let mut output = out.finish(&s);
            output.callback_result_body = result;
            return Ok(output);
        }
        method::ROOT_VOTE_DECIDED => {
            fee(input)?;
            vote::apply_decision(&mut s, &mut out, input)?;
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        method::ROOT_VOTE_EARLY_DECIDED => {
            if !provider_mode(input, &s) {
                return Err(status::NOT_READY);
            }
            fee(input)?;
            let result = vote::apply_early_decision(&mut s, &mut out, input)?;
            let mut output = out.finish(&s);
            output.callback_result_body = result;
            return Ok(output);
        }
        method::ROOT_IDLE => {
            common::shell_only(input.message.extra())?;
            vote::idle(&mut s, &mut out, input)?;
        }
        method::ROOT_ELIGIBILITY_LIST => {
            common::shell_only(input.message.extra())?;
            vote::eligibility_list(&s, &mut out, input)?;
        }
        method::ROOT_SET_BOOSTS_CODES => {
            common::shell_only(input.message.extra())?;
            set_boosts_codes(&mut s, &mut out, input)?;
        }
        _ => return Err(status::MALFORMED),
    }
    Ok(out.finish(&s))
}
// The SDK arena holds the account data, the message frame and patch output.
#[cfg(all(target_arch = "wasm32", not(feature = "system-mint")))]
avm_contract_sdk::export_message_contract!(MiningRoot, arena_bytes = 4_456_448);
#[cfg(all(target_arch = "wasm32", feature = "system-mint"))]
avm_contract_sdk::export_mint_contract!(MiningRoot, arena_bytes = 4_456_448);
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vote_tests;

#[cfg(feature = "provider-eligibility-prototype")]
mod hot_state;

// Local governance receipt/fee-hold prototype only; no production dispatch.
#[cfg(any(test, feature = "provider-eligibility-prototype"))]
mod provider_journal;

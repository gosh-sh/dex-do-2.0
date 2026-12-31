//! Explicit activation of a fresh anchored market on the original d8ac0fdc
//! Root account. The old role0xcc included zero Root metadata, not a journal.
//! This path is not compiled into the fresh default.
use super::*;
use tee_market_api::{Hash, Ids, StreamCode};

// Separate owner-only activation: ordinary set_boosts_codes must not bypass
// the explicit retirement and new market preimage.
const MARKET_ACTIVATED: &str = "tee.mining_root.market_activated";
const MARKET_ACTIVATED_CLASS: u64 = 0xd34ad4305561f7b9;
// ANCH + active IDs + original root account + retired level0 + old epoch
// + old gated-from (fixed option) + old sequence + cutover block/time.
pub(super) const ANCHOR_LEN: usize = 4 + k1::IDS_LEN + 32 + 8 + 8 + 1 + 8 + 8 + 8 + 4;

// The only production account authorized for the initial Shellnet list.
// Its exact account ID commits the original owner/tuple under K1; the
// complete decoded state, native destination and actual owner caller are
// still checked. Only an independently built TEST projection substitutes
// this literal, never a runtime parameter or normal-build path.
static BOOTSTRAP_ACCOUNT: Hash =
    k1::hex32("66dfacc69e0ecbde53ecad752c85e63b8145d0dc6c61424d3c3b48561aa7d5bd");
// Independent exact old Shellnet release tuple readback, not a network id.
const BOOTSTRAP_OLD_IDS_SHA256: Hash =
    k1::hex32("24e9ab5c33de82fbc4b38f3d09473fc71921dc532cd99c1f3e626d8eafdb8651");

fn bootstrap_target(dapp: Hash) -> Address {
    Address::new(dapp, BOOTSTRAP_ACCOUNT)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MarketAnchor {
    pub original_ids: Ids,
    pub retired_level0: u64,
    pub old_epoch_start: u64,
    pub old_gated_from: Option<u64>,
    pub old_next_id: u64,
    pub cutover_block: u64,
    pub cutover_time: u32,
}

/// Keep the old Root package and original address, while all other
/// constructors use the new K1 vector plus the explicit retained root anchor.
/// A reused package ID is legitimate for unchanged binaries; the fresh
/// constructor preimage, not arbitrary package churn, separates addresses.
fn valid_active(ids: &Ids, original: &Ids) -> bool {
    ids != original
        && ids.packages.mining_root == original.packages.mining_root
        && k1::ids_bytes(ids)
            .as_chunks::<32>()
            .0
            .iter()
            .all(|p| *p != [0; 32])
}

impl MarketAnchor {
    pub(super) fn encode_tail(&self, active: &Shared, out: &mut Vec<u8>) {
        out.extend_from_slice(b"ANCH");
        out.extend(k1::ids_bytes(&active.ids));
        active.root_account.encode(out);
        self.retired_level0.encode(out);
        self.old_epoch_start.encode(out);
        self.old_gated_from.is_some().encode(out);
        self.old_gated_from.unwrap_or(0).encode(out);
        self.old_next_id.encode(out);
        self.cutover_block.encode(out);
        self.cutover_time.encode(out);
    }

    pub(super) fn decode_tail(
        gosh: &Hash,
        original_ids: &Ids,
        original_wire: &[u8],
        raw: &[u8],
    ) -> core::result::Result<(Shared, Self), DecodeError> {
        let mut r = Reader::new(raw);
        if r.bytes(4)? != b"ANCH" {
            return Err(DecodeError::Invalid);
        }
        let active_wire = r.bytes(k1::IDS_LEN)?;
        let ids = k1::ids_of(active_wire).ok_or(DecodeError::Invalid)?;
        let root_account: Hash = r.get()?;
        // Both ID wires are the same fixed canonical fields already checked
        // by ids_of. Hash the original constructor preimage directly instead
        // of allocating/serializing it again, and check every active ID.
        if ids == *original_ids
            || ids.packages.mining_root != original_ids.packages.mining_root
            || active_wire.as_chunks::<32>().0.contains(&[0; 32])
            || root_account == [0; 32]
            || root_account
                != k1::account_id_from_init_hash(
                    &original_ids.packages.mining_root,
                    gosh,
                    k1::MINING_ROOT_SALT,
                    &tee_market_api::blake3::hash(original_wire),
                )
        {
            return Err(DecodeError::Invalid);
        }
        let retired_level0: u64 = r.get()?;
        let old_epoch_start = r.get()?;
        let has_gated: bool = r.get()?;
        let gated: u64 = r.get()?;
        let old_gated_from = if has_gated {
            Some(gated)
        } else if gated == 0 {
            None
        } else {
            return Err(DecodeError::Invalid);
        };
        let old_next_id = r.get()?;
        let cutover_block = r.get()?;
        let cutover_time = r.get()?;
        if !r.is_empty()
            || retired_level0 > i64::MAX as u64
            || old_epoch_start > current_epoch(cutover_block)
        {
            return Err(DecodeError::Invalid);
        }
        Ok((
            k1::shared_with_root(gosh, &ids, &root_account),
            Self {
                original_ids: *original_ids,
                retired_level0,
                old_epoch_start,
                old_gated_from,
                old_next_id,
                cutover_block,
                cutover_time,
            },
        ))
    }
}

/// Bounded direct tail check before borrowed journal callbacks and K4.
/// Do not decode/rewrite the entire old population/history on fixed-FUEL
/// callbacks. The original K1 prefix and canonical active anchor are checked
/// against this actual native destination in every retained-root invocation.
pub(super) struct ValidatedAnchor<'a> {
    prefix: &'a [u8],
    active: Shared,
    anchor: MarketAnchor,
}

impl ValidatedAnchor<'_> {
    /// A proof can only be reused by the parser of this exact immutable
    /// prefix. Other inputs must run their original complete decoder.
    pub(super) fn for_prefix(&self, prefix: &[u8]) -> Option<(Shared, MarketAnchor)> {
        core::ptr::eq(self.prefix, prefix).then(|| (self.active, self.anchor.clone()))
    }
}

pub(super) fn validate_prefix(prefix: &[u8], destination: Address) -> Result<ValidatedAnchor<'_>> {
    let mut r = Reader::new(prefix);
    if !anchored_role(r.get::<u8>().map_err(|_| status::MALFORMED)?) {
        return Err(status::MALFORMED);
    }
    let gosh = r.get().map_err(|_| status::MALFORMED)?;
    let original_wire = r.bytes(k1::IDS_LEN).map_err(|_| status::MALFORMED)?;
    let original_ids = k1::ids_of(original_wire).ok_or(status::MALFORMED)?;
    if prefix.len() < 1 + 32 + k1::IDS_LEN + ANCHOR_LEN {
        return Err(status::MALFORMED);
    }
    let suffix = &prefix[prefix.len() - ANCHOR_LEN..];
    let (active, anchor) = MarketAnchor::decode_tail(&gosh, &original_ids, original_wire, suffix)
        .map_err(|_| status::MALFORMED)?;
    if k1::mining_root(&active) != destination {
        return Err(status::UNAUTHORIZED);
    }
    Ok(ValidatedAnchor {
        prefix,
        active,
        anchor,
    })
}

struct Activate {
    expected_level0: u64,
    fresh_ids: Ids,
    codes: Vec<Hash>,
    endpoints: Vec<Vec<u8>>,
}
impl Decode for Activate {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let expected_level0 = r.get()?;
        let fresh_ids = k1::ids_of(r.bytes(k1::IDS_LEN)?).ok_or(DecodeError::Invalid)?;
        let count = usize::try_from(r.get::<u32>()?).map_err(|_| DecodeError::Invalid)?;
        if count == 0 || count > tee_market_api::MAX_BOOSTS_CODES {
            return Err(DecodeError::Invalid);
        }
        let mut codes = Vec::with_capacity(count);
        for _ in 0..count {
            codes.push(r.get()?);
        }
        // The existing no-suffix form remains an ordinary non-target
        // retained activation. Only the exact Shellnet target may use a list.
        let mut endpoints = Vec::new();
        if !r.is_empty() {
            let count = usize::try_from(r.get::<u32>()?).map_err(|_| DecodeError::Invalid)?;
            if count == 0 {
                return Err(DecodeError::Invalid);
            }
            for _ in 0..count {
                let len = usize::try_from(r.get::<u32>()?).map_err(|_| DecodeError::Invalid)?;
                let raw = r.bytes(len)?;
                if !tee_market_api::types::canonical_endpoint(raw)
                    || endpoints.iter().any(|e: &Vec<u8>| e.as_slice() == raw)
                {
                    return Err(DecodeError::Invalid);
                }
                endpoints.push(raw.to_vec());
            }
        }
        Ok(Self {
            expected_level0,
            fresh_ids,
            codes,
            endpoints,
        })
    }
}
#[cfg(test)]
impl Encode for Activate {
    fn encode(&self, out: &mut Vec<u8>) {
        self.expected_level0.encode(out);
        out.extend(k1::ids_bytes(&self.fresh_ids));
        self.codes.encode(out);
        if !self.endpoints.is_empty() {
            self.endpoints.encode(out);
        }
    }
}

struct Old {
    state: State,
    outstanding: bool,
    gated_from: Option<u64>,
}

impl Old {
    /// Exact d8ac0fdc catalog + metadata + votes state. Only the complete old
    /// shape (including FACT/LOCK and any exact old minter suffix) is accepted.
    /// No guessed population cuts, vote code approval or owner configuration.
    fn decode(raw: &[u8]) -> core::result::Result<Self, DecodeError> {
        if raw.len() > MAX_ACCOUNT_DATA_BYTES {
            return Err(DecodeError::Invalid);
        }
        let mut r = Reader::new(raw);
        if r.get::<u8>()? != ROLE_PROVIDER_SHADOW {
            return Err(DecodeError::Invalid);
        }
        let gosh: Hash = r.get()?;
        let ids = k1::ids_of(r.bytes(k1::IDS_LEN)?).ok_or(DecodeError::Invalid)?;
        // Actual d8ac0fdc original K1 tuple uses zero metadata. Configured
        // alternative deploy preimages require a separate migration.
        if r.get::<Hash>()? != [0; 32] {
            return Err(DecodeError::Invalid);
        }
        let shared = k1::shared(&gosh, &ids);
        let code_locked = r.get()?;
        let reward: RewardConfig = r.get()?;
        let epoch_start = r.get()?;
        let count = usize::from(r.get::<u16>()?);
        if count > MAX_TAP_EPOCHS {
            return Err(DecodeError::Invalid);
        }
        let mut taps = Vec::with_capacity(count);
        for _ in 0..count {
            taps.push(r.get()?);
        }
        let mut levels = [0; MAMABOARD_LEVELS];
        for level in &mut levels {
            *level = r.get::<u64>()? as i64;
        }
        let len = r.get::<u32>()? as usize;
        let mut v = Reader::new(r.bytes(len)?);
        let listed = v.get::<Vec<vote::Listed>>()?;
        let gated_from = v.get::<Option<u64>>()?;
        let len = v.get::<u32>()? as usize;
        let proposals = v.bytes(len)?.to_vec();
        let p = if proposals.is_empty() {
            vote::Proposals::default()
        } else {
            vote::Proposals::from_bytes(&proposals)?
        };
        let mut boosts_codes = Vec::new();
        if !v.is_empty() {
            let count = usize::from(v.get::<u8>()?);
            if count == 0 || count > tee_market_api::MAX_BOOSTS_CODES {
                return Err(DecodeError::Invalid);
            }
            for _ in 0..count {
                boosts_codes.push(vote::BoostsCode {
                    code: v.get()?,
                    from_epoch: v.get()?,
                    from_time: v.get()?,
                });
            }
        }
        if !v.is_empty() || r.bytes(4)? != b"FACT" {
            return Err(DecodeError::Invalid);
        }
        let vote_code: StreamCode = r.get()?;
        if r.bytes(4)? != b"LOCK" {
            return Err(DecodeError::Invalid);
        }
        let total_locked = r.get()?;
        // These are supported only for an unchanged rollback upgrade. They
        // must never be silently discarded during the one-time activation.
        let tail = !r.is_empty();
        if tail {
            let _: Address = r.get()?;
            if !r.is_empty() {
                let count = usize::from(r.get::<u16>()?);
                if count == 0 {
                    let n = usize::from(r.get::<u16>()?);
                    if n == 0 {
                        return Err(DecodeError::Invalid);
                    }
                    r.bytes(n * (64 + 16))?;
                } else {
                    r.bytes(count * (64 + 16 + 8 + 2))?;
                    if !matches!(r.bytes(r.remaining())?, [] | [1] | [2]) {
                        return Err(DecodeError::Invalid);
                    }
                }
            }
        }
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        let outstanding = !taps.is_empty()
            || !listed.is_empty()
            || !boosts_codes.is_empty()
            || p.open != 0
            || total_locked != 0
            || tail;
        Ok(Self {
            state: State {
                total_locked,
                vote_code,
                shared,
                prep_mode: false,
                code_locked,
                reward_configured: false,
                reward,
                paused_reward_cap: None,
                epoch_start,
                taps,
                levels,
                votes: vote::Votes {
                    listed,
                    proposals,
                    boosts_codes,
                },
                population: Vec::new(),
                market_anchor: None,
            },
            outstanding,
            gated_from,
        })
    }
}

pub(super) fn is_old_unactivated(raw: &[u8]) -> bool {
    raw.first() == Some(&ROLE_PROVIDER_SHADOW) && !provider_journal::has_footer(raw)
}

pub(super) fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    process_bound(input, bootstrap_target(input.destination.dapp_id))
}

fn process_bound(input: &MessageInput<'_>, target: Address) -> Result<MessageOutput> {
    if input.message.is_deploy() || input.message.is_callback() {
        return Err(status::MALFORMED);
    }
    // Before activation the only permitted operations are the existing
    // owner-authorized unchanged rollback upgrade and explicit approval.
    // An ambiguous/malformed old role is not classified as a valid legacy state.
    let m = input.message.method_id();
    let permitted = matches!(m, method::CODE_UPGRADE | method::ROOT_ACTIVATE_MARKET);
    if permitted {
        common::shell_only(input.message.extra())?;
        common::from_dapp_root(input)?;
    }
    let old = Old::decode(input.state).map_err(|_| status::MALFORMED)?;
    if !permitted {
        return Err(status::NOT_READY);
    }
    let mut state = old.state;
    if addr(input.destination) != k1::mining_root(&state.shared) {
        return Err(status::UNAUTHORIZED);
    }
    if m == method::CODE_UPGRADE {
        return authorized_code_upgrade(input, state.code_locked, unchanged_state);
    }
    if old.outstanding || state.levels[1..].iter().any(|&count| count != 0) {
        return Err(status::NOT_READY);
    }
    let activation: Activate = args(input.message.body())?;
    let target_list = addr(input.destination) == target;
    if target_list != !activation.endpoints.is_empty() {
        return Err(status::UNAUTHORIZED);
    }
    if target_list
        && common::crypto::sha256(&k1::ids_bytes(&state.shared.ids)) != BOOTSTRAP_OLD_IDS_SHA256
    {
        return Err(status::UNAUTHORIZED);
    }
    if !valid_active(&activation.fresh_ids, &state.shared.ids)
        || u64::try_from(state.levels[0]).ok() != Some(activation.expected_level0)
        || state.epoch_start > current_epoch(input.context.block_seq_no.into())
    {
        return Err(status::MALFORMED);
    }
    let next_id = state.votes.proposals()?.next_id;
    let archive = MarketAnchor {
        original_ids: state.shared.ids,
        retired_level0: activation.expected_level0,
        old_epoch_start: state.epoch_start,
        old_gated_from: old.gated_from,
        old_next_id: next_id,
        cutover_block: input.context.block_seq_no.into(),
        cutover_time: block_time(input),
    };
    state.shared = k1::shared_with_root(
        &state.shared.gosh,
        &activation.fresh_ids,
        &input.destination.account_id,
    );
    state.levels[0] = 0;
    state.market_anchor = Some(archive);
    let footer = provider_journal::initial_footer_after(next_id).ok_or(status::FULL)?;
    if state.vote_code.package_id == [0; 32] {
        return Err(status::MALFORMED);
    }
    // No pending original Vote child remains. Its factory is not a member
    // of the immutable 11-ID Shared tuple; select the fresh canonical Vote
    // package rather than assume that the old package can accept updates.
    state.vote_code = mining_vote_code();
    let vote_package = state.vote_code.package_id;
    let mut out = Out::new();
    set_boosts_codes_list(&mut state, &mut out, input, activation.codes)?;
    let root = addr(input.destination);
    if activation.expected_level0 != 0 {
        out.event(
            event::ROOT_COUNTS,
            &[root],
            &[
                ("count", EventValue::U64(0)),
                ("level", EventValue::U64(0)),
                ("negative", EventValue::U64(0)),
            ],
        );
    }
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: MARKET_ACTIVATED_CLASS,
        event_name: MARKET_ACTIVATED.into(),
        topics: vec![root.0.to_vec()],
        fields_binary: common::event_fields(&[
            (
                "cutover_epoch",
                EventValue::U64(current_epoch(input.context.block_seq_no.into())),
            ),
            (
                "fresh_ids_hash",
                EventValue::Data(
                    tee_market_api::blake3::hash(&k1::ids_bytes(&state.shared.ids)).to_vec(),
                ),
            ),
            (
                "retired_level0",
                EventValue::U64(activation.expected_level0),
            ),
        ]),
    });
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
        event_name: event::ROOT_VOTE_FACTORY.into(),
        topics: vec![root.0.to_vec()],
        fields_binary: common::event_fields(&[(
            "package",
            EventValue::Data(vote_package.to_vec()),
        )]),
    });
    total_locked_event(&mut out, root, state.total_locked);
    // Preserve all existing reward fields. The new explicit configured
    // latch stays false until the established owner SET_PARAMS call.
    let mut raw = state.to_bytes();
    debug_assert_eq!(raw[0], ROLE_PROVIDER_ANCHORED);
    raw.extend(footer);
    if target_list {
        // The ordinary state is written at once. A refused provider Init only
        // returns its SHELL; the holders can admit that endpoint by a vote.
        let mut required = 0u128;
        for endpoint in &activation.endpoints {
            required = required
                .checked_add(provider_journal::shellnet_bootstrap_provider(
                    &mut out,
                    root,
                    common::crypto::sha256(endpoint),
                ))
                .ok_or(status::FULL)?;
        }
        if amount_of(input.message.extra(), SHELL_CURRENCY_ID) != required
            || amount_of(input.extra, SHELL_CURRENCY_ID) < required
        {
            return Err(status::NOT_COVERED);
        }
    }
    Ok(out.finish_raw(raw))
}

#[cfg(test)]
#[path = "shellnet_bootstrap_tests.rs"]
mod bootstrap_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use common::{
        avm,
        testing::{self, Call},
    };

    pub(super) fn old_bytes(state: &State, gated_from: Option<u64>) -> Vec<u8> {
        // Original d8ac0fdc codec, deliberately independent of current State::encode.
        let mut out = vec![ROLE_PROVIDER_SHADOW];
        state.shared.gosh.encode(&mut out);
        out.extend(k1::ids_bytes(&state.shared.ids));
        [0u8; 32].encode(&mut out);
        state.code_locked.encode(&mut out);
        state.reward.encode(&mut out);
        state.epoch_start.encode(&mut out);
        (state.taps.len() as u16).encode(&mut out);
        for tap in &state.taps {
            tap.encode(&mut out);
        }
        for level in state.levels {
            (level as u64).encode(&mut out);
        }
        let mut votes = state.votes.listed.to_bytes();
        gated_from.encode(&mut votes);
        (state.votes.proposals.len() as u32).encode(&mut votes);
        votes.extend(&state.votes.proposals);
        if !state.votes.boosts_codes.is_empty() {
            (state.votes.boosts_codes.len() as u8).encode(&mut votes);
            for c in &state.votes.boosts_codes {
                c.code.encode(&mut votes);
                c.from_epoch.encode(&mut votes);
                c.from_time.encode(&mut votes);
            }
        }
        (votes.len() as u32).encode(&mut out);
        out.extend(votes);
        out.extend(b"FACT");
        state.vote_code.encode(&mut out);
        out.extend(b"LOCK");
        state.total_locked.encode(&mut out);
        out
    }

    pub(super) fn fixture() -> State {
        let mut levels = [0; MAMABOARD_LEVELS];
        levels[0] = 14;
        let mut reward = RewardConfig::genesis(100_000);
        reward.reward_sum = 775;
        reward.reward_adjustment = 0;
        reward.reward_period = 263_060;
        reward.min_reward_period = 520_000;
        reward.reward_last_time = 120_000;
        reward.calc_reward_num = 2;
        State {
            total_locked: 0,
            vote_code: k1::child_code(&[11; 32], &[12; 32]),
            shared: testing::shared(),
            prep_mode: false,
            code_locked: false,
            reward_configured: false,
            reward,
            paused_reward_cap: None,
            epoch_start: 145_000,
            taps: Vec::new(),
            levels,
            votes: vote::Votes {
                proposals: vote::Proposals {
                    next_id: 7,
                    open: 0,
                }
                .to_bytes(),
                ..vote::Votes::default()
            },
            population: Vec::new(),
            market_anchor: None,
        }
    }

    pub(super) fn admin(state: &State, method: u64, body: Vec<u8>, mode: StateOutputMode) -> Call {
        let root = k1::mining_root(&state.shared);
        let mut c = Call::new(
            avm(root),
            Caller::Internal(avm(k1::multisig(&state.shared))),
            method,
            body,
            1_798_500_000,
        );
        c.seq_no = 3_045_460;
        c.mode = mode;
        c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE)];
        c.balance = vec![(SHELL_CURRENCY_ID, 2_000 * tee_market_api::FEE_UNIT)];
        c
    }

    pub(super) fn new_ids(old: &Shared) -> Ids {
        // Reuse several unchanged code packages intentionally; the anchored
        // preimage makes every non-Root canonical account distinct anyway.
        let mut ids = old.ids;
        ids.packages.wallet = [0x71; 32];
        ids.packages.boosts = [0x72; 32];
        ids.packages.parameters = [0x73; 32];
        ids
    }

    fn new_shared(old: &Shared) -> Shared {
        k1::shared_with_root(&old.gosh, &new_ids(old), &k1::mining_root(old).account_id())
    }

    fn activate(state: &State, expected: u64, ids: Ids, mode: StateOutputMode) -> Call {
        admin(
            state,
            method::ROOT_ACTIVATE_MARKET,
            Activate {
                expected_level0: expected,
                fresh_ids: ids,
                codes: vec![[77u8; 32]],
                endpoints: Vec::new(),
            }
            .to_body(),
            mode,
        )
    }

    fn approve(state: &State, mode: StateOutputMode) -> Call {
        activate(state, 14, new_ids(&state.shared), mode)
    }

    fn check_activation(raw: &[u8], old: &State) -> Vec<u8> {
        let expected = mining_vote_code();
        let mut result = Vec::new();
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            let call = approve(old, mode);
            let output = testing::call::<MiningRoot>(raw, call.clone());
            assert_eq!(output.status_code, 0, "{output:?}");
            assert!(output.code_upgrade_intent.is_none());
            assert!(output.outbound_intents.is_empty());
            assert!(output.callback_intents.is_empty());
            let next = testing::applied(raw, &output);
            assert_eq!(next[0], ROLE_PROVIDER_ANCHORED);
            assert_eq!(&next[1..385], &raw[1..385]);
            assert!(output
                .event_intents
                .iter()
                .any(|e| e.event_name == MARKET_ACTIVATED));
            let mut prefix = next.clone();
            let footer =
                provider_journal::initial_footer_after(old.votes.proposals().unwrap().next_id)
                    .unwrap();
            assert!(prefix.ends_with(&footer));
            prefix.truncate(prefix.len() - footer.len());
            let state = State::from_bytes(&prefix).unwrap();
            assert_eq!(state.shared, new_shared(&old.shared));
            assert_eq!(k1::mining_root(&state.shared), k1::mining_root(&old.shared));
            assert_ne!(k1::parameters(&state.shared), k1::parameters(&old.shared));
            let archive = state.market_anchor.as_ref().unwrap();
            assert_eq!(archive.original_ids, old.shared.ids);
            assert_eq!(archive.retired_level0, old.levels[0] as u64);
            assert_eq!(archive.old_epoch_start, old.epoch_start);
            assert_eq!(archive.old_gated_from, Some(145_000));
            assert_eq!(archive.old_next_id, old.votes.proposals().unwrap().next_id);
            assert_eq!(archive.cutover_block, u64::from(call.seq_no));
            assert_eq!(archive.cutover_time, call.time);
            assert_eq!(state.reward, old.reward);
            assert_eq!(state.epoch_start, old.epoch_start);
            assert_eq!(state.levels, [0; MAMABOARD_LEVELS]);
            assert_eq!(state.code_locked, old.code_locked);
            assert_eq!(state.total_locked, old.total_locked);
            assert_eq!(state.taps, old.taps);
            assert_eq!(state.votes.proposals, old.votes.proposals);
            assert_eq!(state.vote_code, expected);
            assert_eq!(state.vote_code.package_id, expected.package_id);
            assert!(!state.reward_configured);
            assert_eq!(state.paused_reward_cap, None);
            assert!(state.population.is_empty());
            assert!(state.votes.listed.is_empty());
            assert_eq!(state.votes.boosts_codes.len(), 1);
            let code = state.votes.boosts_codes[0];
            assert_eq!(code.code, [77; 32]);
            assert_eq!(
                code.from_epoch,
                current_epoch(call.seq_no.into()) + REWARD_EPOCH_BLOCKS
            );
            if !result.is_empty() {
                assert_eq!(result, next);
            }
            result = next;
            // Activation cannot be replayed. A subsequent ordinary approval
            // retains the exact original admission epoch and archive.
            let repeat = testing::call::<MiningRoot>(&result, call);
            assert_ne!(repeat.status_code, 0);
            assert!(repeat.state_update.is_none());
            let approve = admin(
                old,
                method::ROOT_SET_BOOSTS_CODES,
                vec![[77u8; 32]].to_body(),
                mode,
            );
            let repeat = testing::call::<MiningRoot>(&result, approve);
            assert_eq!(repeat.status_code, 0);
            assert_eq!(testing::applied(&result, &repeat), result);
        }
        result
    }

    fn upgrade_body() -> Vec<u8> {
        let mut body = b"ACUG".to_vec();
        body.extend([33; 32]);
        body.extend([44; 32]);
        body.extend([0; 4]);
        body
    }

    #[test]
    fn hybrid_activation_and_rollback_preserve_exact_legacy_state() {
        let old = fixture();
        let raw = old_bytes(&old, Some(145_000));
        let next = check_activation(&raw, &old);
        for data in [&raw, &next] {
            for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
                let call = admin(&old, method::CODE_UPGRADE, upgrade_body(), mode);
                let out = testing::call::<MiningRoot>(data, call.clone());
                assert_eq!(out.status_code, 0, "{out:?}");
                assert!(out.code_upgrade_intent.is_some());
                assert_eq!(testing::applied(data, &out), *data);
                let mut foreign = call;
                foreign.from = Caller::Internal(avm(Address::new([8; 32], [8; 32])));
                assert_eq!(
                    testing::call::<MiningRoot>(data, foreign).status_code,
                    status::UNAUTHORIZED
                );
            }
        }
        let mut locked = old.clone();
        locked.code_locked = true;
        let locked_raw = old_bytes(&locked, Some(145_000));
        assert_eq!(
            testing::call::<MiningRoot>(
                &locked_raw,
                admin(
                    &locked,
                    method::CODE_UPGRADE,
                    upgrade_body(),
                    StateOutputMode::DataPatchList
                )
            )
            .status_code,
            status::UNAUTHORIZED
        );
        let mut foreign = approve(&old, StateOutputMode::DataPatchList);
        foreign.from = Caller::Internal(avm(Address::new([0xee; 32], [0xee; 32])));
        assert_eq!(
            testing::call::<MiningRoot>(&raw, foreign).status_code,
            status::UNAUTHORIZED
        );
        // No ordinary pre-activation call may modify the original state.
        let receive = admin(
            &old,
            method::RECEIVE,
            Vec::new(),
            StateOutputMode::DataPatchList,
        );
        assert_eq!(
            testing::call::<MiningRoot>(&raw, receive).status_code,
            status::NOT_READY
        );
    }

    #[test]
    fn anchored_activation_requires_explicit_exact_retirement_and_tuple() {
        let old = fixture();
        let raw = old_bytes(&old, Some(145_000));
        let mode = StateOutputMode::DataPatchList;
        let bypass = admin(
            &old,
            method::ROOT_SET_BOOSTS_CODES,
            vec![[77u8; 32]].to_body(),
            mode,
        );
        assert_eq!(
            testing::call::<MiningRoot>(&raw, bypass).status_code,
            status::NOT_READY
        );
        for (expected, ids) in [
            (13, new_ids(&old.shared)),
            (15, new_ids(&old.shared)),
            (14, old.shared.ids),
        ] {
            let output = testing::call::<MiningRoot>(&raw, activate(&old, expected, ids, mode));
            assert_eq!(output.status_code, status::MALFORMED);
            assert!(output.state_update.is_none());
        }
        let mut wrong = new_ids(&old.shared);
        wrong.packages.mining_root = [0x88; 32];
        assert_eq!(
            testing::call::<MiningRoot>(&raw, activate(&old, 14, wrong, mode)).status_code,
            status::MALFORMED
        );
        wrong = new_ids(&old.shared);
        wrong.packages.wallet = [0; 32];
        assert_eq!(
            testing::call::<MiningRoot>(&raw, activate(&old, 14, wrong, mode)).status_code,
            status::MALFORMED
        );
        let mut other_level = old.clone();
        other_level.levels[8] = 3;
        let other_raw = old_bytes(&other_level, Some(145_000));
        assert_eq!(
            testing::call::<MiningRoot>(&other_raw, approve(&other_level, mode)).status_code,
            status::NOT_READY
        );
        let next = check_activation(&raw, &old);
        let mut malformed = next.clone();
        let footer = provider_journal::initial_footer_after(7).unwrap();
        let tail = malformed.len() - footer.len() - ANCHOR_LEN;
        malformed[tail + 4 + k1::IDS_LEN] ^= 1;
        assert_eq!(
            testing::call::<MiningRoot>(
                &malformed,
                admin(&old, method::CODE_UPGRADE, upgrade_body(), mode)
            )
            .status_code,
            status::MALFORMED
        );
        let mut wrong_destination = admin(&old, method::CODE_UPGRADE, upgrade_body(), mode);
        wrong_destination.to.account_id = [0x81; 32];
        assert_eq!(
            testing::call::<MiningRoot>(&next, wrong_destination).status_code,
            status::UNAUTHORIZED
        );
    }

    #[test]
    fn hybrid_activation_refuses_any_outstanding_legacy_obligation() {
        let mut old = fixture();
        old.total_locked = 1;
        let raw = old_bytes(&old, Some(145_000));
        assert_eq!(
            testing::call::<MiningRoot>(&raw, approve(&old, StateOutputMode::DataPatchList))
                .status_code,
            status::NOT_READY
        );
        // Original lock/stake can still be recovered by owner rollback,
        // never by automatic conversion of the unresolved contents.
        let out = testing::call::<MiningRoot>(
            &raw,
            admin(
                &old,
                method::CODE_UPGRADE,
                upgrade_body(),
                StateOutputMode::DataPatchList,
            ),
        );
        assert_eq!(out.status_code, 0);
        assert_eq!(testing::applied(&raw, &out), raw);
        old.total_locked = 0;
        old.votes.proposals = vote::Proposals {
            next_id: 7,
            open: 1,
        }
        .to_bytes();
        let raw = old_bytes(&old, Some(145_000));
        assert_eq!(
            testing::call::<MiningRoot>(&raw, approve(&old, StateOutputMode::DataPatchList))
                .status_code,
            status::NOT_READY
        );
        old.votes.proposals = vote::Proposals {
            next_id: 7,
            open: 0,
        }
        .to_bytes();
        old.votes.boosts_codes.push(vote::BoostsCode {
            code: [23; 32],
            from_epoch: 145_000,
            from_time: 100_000,
        });
        let raw = old_bytes(&old, Some(145_000));
        assert_eq!(
            testing::call::<MiningRoot>(&raw, approve(&old, StateOutputMode::DataPatchList))
                .status_code,
            status::NOT_READY
        );
    }

    #[test]
    fn approved_new_market_authenticates_only_anchored_boosts_after_owner_configures_reward() {
        let old = fixture();
        let raw = old_bytes(&old, Some(145_000));
        let migrated = check_activation(&raw, &old);
        let epoch = current_epoch(3_045_460) + REWARD_EPOCH_BLOCKS;
        let key = [29; 32];
        let active = new_shared(&old.shared);
        let old_sender = k1::boosts(&old.shared, &k1::wallet(&old.shared, &key));
        let sender = k1::boosts(&active, &k1::wallet(&active, &key));
        assert_ne!(sender, old_sender);
        let tap = |code| {
            let mut c = admin(
                &old,
                method::ROOT_GET_TAP,
                TapInput {
                    amount: 5,
                    epoch,
                    level: 0,
                    wallet_key: key,
                    provider: [33; 32],
                    code,
                }
                .to_body(),
                StateOutputMode::DataPatchList,
            );
            c.from = Caller::Internal(avm(sender));
            c.seq_no = epoch as u32;
            c
        };
        assert_eq!(
            testing::call::<MiningRoot>(&migrated, tap([77; 32])).status_code,
            status::NOT_READY
        );
        let config = admin(
            &old,
            method::ROOT_SET_PARAMS,
            old.reward.to_body(),
            StateOutputMode::DataPatchList,
        );
        let enabled = testing::call::<MiningRoot>(&migrated, config);
        assert_eq!(enabled.status_code, 0);
        let enabled = testing::applied(&migrated, &enabled);
        let mut old_claim = admin(
            &old,
            method::ROOT_TAP_REWARD,
            TapReward {
                epoch,
                wallet_key: key,
                portions: vec![tee_market_api::Tap {
                    epoch,
                    level: 0,
                    amount: 5,
                    provider: [33; 32],
                }],
                code: [77; 32],
            }
            .to_body(),
            StateOutputMode::DataPatchList,
        );
        old_claim.from = Caller::Internal(avm(old_sender));
        old_claim.seq_no = epoch as u32;
        assert_eq!(
            testing::call::<MiningRoot>(&enabled, old_claim).status_code,
            status::UNAUTHORIZED
        );
        let mut old_tap = tap([77; 32]);
        old_tap.from = Caller::Internal(avm(old_sender));
        assert_eq!(
            testing::call::<MiningRoot>(&enabled, old_tap).status_code,
            status::UNAUTHORIZED
        );
        // The fresh child joins exactly once its own new membership; it is
        // not an additional registration of the retired population.
        let mut join = admin(
            &old,
            method::ROOT_INITIAL_JOIN,
            key.to_body(),
            StateOutputMode::DataPatchList,
        );
        join.from = Caller::Internal(avm(sender));
        join.value = vec![(
            SHELL_CURRENCY_ID,
            tee_market_api::ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE,
        )];
        let mut old_join = join.clone();
        old_join.from = Caller::Internal(avm(old_sender));
        assert_eq!(
            testing::call::<MiningRoot>(&enabled, old_join).status_code,
            status::UNAUTHORIZED
        );
        let joined = testing::call::<MiningRoot>(&enabled, join);
        assert_eq!(joined.status_code, 0, "{joined:?}");
        let enabled = testing::applied(&enabled, &joined);
        let unapproved = testing::call::<MiningRoot>(&enabled, tap([88; 32]));
        assert_eq!(unapproved.status_code, 0);
        let denied = testing::applied(&enabled, &unapproved);
        // Current provider authority never substitutes an unapproved code.
        assert!(!unapproved
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_TAP));
        let mut foreign = tap([77; 32]);
        foreign.from = Caller::Internal(avm(Address::new([0xee; 32], [0xee; 32])));
        assert_eq!(
            testing::call::<MiningRoot>(&denied, foreign).status_code,
            status::UNAUTHORIZED
        );
        let accepted = testing::call::<MiningRoot>(&denied, tap([77; 32]));
        assert_eq!(accepted.status_code, 0, "{accepted:?}");
        assert!(accepted
            .event_intents
            .iter()
            .any(|e| e.event_name == event::ROOT_TAP));
        let mut prefix = testing::applied(&denied, &accepted);
        // No journal tickets are created by ordinary tap traffic.
        prefix.truncate(prefix.len() - provider_journal::initial_footer_after(7).unwrap().len());
        let next = State::from_bytes(&prefix).unwrap();
        assert_eq!(next.shared, active);
        assert_eq!(next.levels[0], 1);
        assert!(next.levels[1..].iter().all(|l| *l == 0));
        assert_eq!(&prefix[1..385], &raw[1..385]);
        assert_eq!(next.market_anchor.as_ref().unwrap().retired_level0, 14);
        assert_eq!(next.reward.reward_sum, old.reward.reward_sum);
        assert_eq!(
            next.taps.iter().find(|t| t.epoch == epoch).unwrap().taps[0],
            5
        );
        assert!(next.votes.listed.is_empty());
    }

    #[test]
    fn empty_old_population_can_activate_only_by_explicit_anchored_market() {
        let mut old = fixture();
        old.levels[0] = 0;
        let raw = old_bytes(&old, Some(145_000));
        let out = testing::call::<MiningRoot>(
            &raw,
            activate(&old, 0, new_ids(&old.shared), StateOutputMode::FullReplace),
        );
        assert_eq!(out.status_code, 0, "{out:?}");
        let mut prefix = testing::applied(&raw, &out);
        let footer = provider_journal::initial_footer_after(7).unwrap();
        prefix.truncate(prefix.len() - footer.len());
        let active = State::from_bytes(&prefix).unwrap();
        assert_eq!(active.levels, [0; MAMABOARD_LEVELS]);
        assert_eq!(active.market_anchor.unwrap().retired_level0, 0);
        // No second Root is instantiated over an anchored constructor.
        let shared = new_shared(&old.shared);
        let call = Call::new(
            avm(k1::mining_root(&shared)),
            Caller::Internal(avm(k1::multisig(&shared))),
            0,
            testing::envelope(
                shared.ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::shared_init(&shared),
            ),
            1_798_500_000,
        );
        assert_eq!(
            testing::init::<MiningRoot>(call).status_code,
            status::MALFORMED
        );
    }

    #[test]
    fn exact_captured_shellnet_legacy_root_read_only() {
        let Ok(path) = std::env::var("SHELLNET_LEGACY_ROOT_STATE") else {
            return;
        };
        let raw = std::fs::read(path).unwrap();
        assert_eq!(raw.len(), 1437);
        let old = Old::decode(&raw).unwrap();
        assert!(!old.outstanding);
        assert_eq!(old.state.reward.reward_sum, 0);
        assert_eq!(old.state.reward.reward_adjustment, 0);
        assert_eq!(old.state.reward.reward_period, 263_060);
        assert_eq!(old.state.reward.min_reward_period, 520_000);
        assert_eq!(old.state.reward.reward_last_time, 1_798_203_112);
        assert_eq!(old.state.reward.network_start, 1_797_676_992);
        assert_eq!(old.state.reward.calc_reward_num, 2);
        assert_eq!(old.state.epoch_start, 145_000);
        assert_eq!(old.state.levels[0], 14);
        assert!(old.state.levels[1..].iter().all(|l| *l == 0));
        assert_eq!(old_bytes(&old.state, Some(145_000)), raw);
        // The real read-only bytes are the input to an isolated native guest
        // invocation only; no signed network message or account mutation.
        check_activation(&raw, &old.state);
    }
}

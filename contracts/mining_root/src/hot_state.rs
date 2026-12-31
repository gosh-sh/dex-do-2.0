//! Checked borrowed state for ordinary provider Root work and claims.
//! No other history, votes, journal or anchor bytes are re-encoded.
//! Normal skipped epochs and late records use the same bounded raw metadata.
use super::*;

const TAP_LEN: usize = 8 + 16 + 8 * MAMABOARD_LEVELS + 8 * MAMABOARD_VECTOR_SIZE;
const CUT_LEN: usize = 8 + 8 * MAMABOARD_LEVELS;
const B_OFFSET: usize = 24 + 8 * MAMABOARD_LEVELS;
const B_BYTES: usize = 8 * MAMABOARD_VECTOR_SIZE;
/// Ordinary native self preparation, not deferred-self (incompatible with mint).
pub(super) const PREPARE_METHOD: u64 = method::ROOT_PREPARE_EPOCH;
// Root's own optional reserve, measured before publication; one message may
// prepare the current and one late record. Not a commercial attachment.
pub(super) const PREPARE_ONE_FUEL: u128 = 4_100_000_000;
pub(super) const PREPARE_PAIR_SAME_FUEL: u128 = 4_300_000_000;
pub(super) const PREPARE_PAIR_DISTINCT_FUEL: u128 = 7_800_000_000;

fn prepare_fuel(rows: &[TapEpoch]) -> Result<u128> {
    match rows {
        [_] => Ok(PREPARE_ONE_FUEL),
        [a, b] if a.coefficients == b.coefficients => Ok(PREPARE_PAIR_SAME_FUEL),
        [_, _] => Ok(PREPARE_PAIR_DISTINCT_FUEL),
        _ => Err(status::MALFORMED),
    }
}

struct TapMeta {
    at: usize,
    epoch: u64,
    basic: u128,
}

#[derive(Default)]
struct PopulationDelta {
    removed: usize,
    new_start: Option<u64>,
    new_count: usize,
    frozen_levels: Option<[i64; MAMABOARD_LEVELS]>,
}

struct Hot {
    state: State,
    kind: u64,
    epoch_at: usize,
    reward_at: usize,
    tap_count: usize,
    tap_at: Option<usize>,
    tap_rows: Vec<TapMeta>,
    tap_change: Option<(usize, u64)>,
    prepared_tap: bool,
    levels_at: usize,
    locked_at: usize,
    pop_count: usize,
    pop_first: Option<u64>,
    pop_last: Option<u64>,
    pause_at: usize,
    pause_len: usize,
    removed_taps: Vec<usize>,
    new_taps: Vec<TapEpoch>,
    epoch_changed: bool,
    pop_delta: PopulationDelta,
}

impl Hot {
    fn open(
        raw: &[u8],
        kind: u64,
        wanted: Option<u64>,
        cur: u64,
        #[cfg(feature = "shellnet-hybrid")] checked_anchor: Option<
            &shellnet_hybrid::ValidatedAnchor<'_>,
        >,
    ) -> core::result::Result<Option<Self>, DecodeError> {
        let mut r = Reader::new(raw);
        let role: u8 = r.get()?;
        if !provider_role(role) {
            return Ok(None);
        }
        let gosh = r.get()?;
        let ids_wire = r.bytes(k1::IDS_LEN)?;
        let ids = k1::ids_of(ids_wire).ok_or(DecodeError::Invalid)?;
        let code_locked = r.get()?;
        let reward_at = r.position();
        let reward: RewardConfig = r.get()?;
        let epoch_at = r.position();
        let epoch_start: u64 = r.get()?;
        if !epoch_start.is_multiple_of(REWARD_EPOCH_BLOCKS) {
            return Ok(None);
        }
        let advances = kind == method::ROOT_GET_TAP && epoch_start < cur;
        // A historical header ahead of the receiver's epoch remains on
        // the complete path, as does a legacy provider list.
        if kind != method::ROOT_TAP_REWARD && epoch_start > cur {
            return Ok(None);
        }
        let tap_count = r.position();
        let n: u16 = r.get()?;
        if usize::from(n) > MAX_TAP_EPOCHS {
            return Err(DecodeError::Invalid);
        }
        let mut taps = Vec::new();
        let mut tap_at = None;
        let mut tap_rows: Vec<TapMeta> = Vec::new();
        for _ in 0..n {
            let at = r.position();
            let raw = r.bytes(TAP_LEN)?;
            let id = u64::from_le_bytes(raw[..8].try_into().unwrap());
            if kind == method::ROOT_VOTE_FUNDS {
                // The old complete decoder checks every pending snapshot.
                // Ready fields are fixed integers; for a pending row retain
                // exactly the padding, signed-level and role checks without
                // copying or decoding the unrelated tap/coefficients arrays.
                let coefficients = &raw[B_OFFSET..];
                let marker = u64::from_le_bytes(coefficients[B_BYTES - 8..].try_into().unwrap());
                // Keep the already measured borrowed slice iteration unchanged.
                #[allow(clippy::chunks_exact_to_as_chunks)]
                if marker == TapEpoch::PENDING
                    && (!prep_role(role)
                        || coefficients[MAMABOARD_LEVELS * 8..B_BYTES - 8]
                            .iter()
                            .any(|&v| v != 0)
                        || coefficients[..MAMABOARD_LEVELS * 8]
                            .chunks_exact(8)
                            .any(|v| v[7] & 0x80 != 0))
                {
                    return Err(DecodeError::Invalid);
                }
            }
            if wanted == Some(id) && tap_at.is_none() {
                if kind == method::ROOT_TAP_REWARD {
                    let tap = TapEpoch::from_bytes(raw)?;
                    if tap.pending() && (!prep_role(role) || tap.pending_levels().is_err()) {
                        return Err(DecodeError::Invalid);
                    }
                    taps.push(tap);
                }
                tap_at = Some(at);
            }
            if advances {
                // Reachable ordinary records have unique epochs; otherwise
                // preserve the full reference path's exact handling.
                if tap_rows.iter().any(|e| e.epoch == id)
                    || id.checked_add(MINER_REWARD_DELAY).is_none()
                {
                    return Ok(None);
                }
                tap_rows.push(TapMeta {
                    at,
                    epoch: id,
                    basic: u128::from_le_bytes(raw[8..24].try_into().unwrap()),
                });
            }
        }
        let levels_at = r.position();
        let mut levels = [0; MAMABOARD_LEVELS];
        if matches!(
            kind,
            method::ROOT_LEVEL_TRANSITION | method::ROOT_INITIAL_JOIN
        ) {
            for count in &mut levels {
                *count = r.get::<u64>()? as i64;
            }
        } else {
            r.bytes(8 * MAMABOARD_LEVELS)?;
        }
        let n: u32 = r.get()?;
        let vote_bytes = r.bytes(n as usize)?;
        // A retained legacy provider list (if any) uses its full decoder.
        let mut vr = Reader::new(vote_bytes);
        if vr.get::<u32>()? != 0 {
            return Ok(None);
        }
        if !matches!(vr.get::<u32>()?, 0 | 16) {
            return Ok(None);
        }
        let votes = vote::Votes::from_bytes(vote_bytes)?;
        if r.bytes(4)? != b"FACT" {
            return Err(DecodeError::Invalid);
        }
        let vote_code = r.get()?;
        if r.bytes(4)? != b"LOCK" {
            return Err(DecodeError::Invalid);
        }
        let locked_at = r.position();
        let total_locked = r.get()?;
        if r.bytes(4)? != b"RCFG" {
            return Err(DecodeError::Invalid);
        }
        let reward_configured: bool = r.get()?;
        if r.bytes(4)? != b"PCUT" {
            return Err(DecodeError::Invalid);
        }
        let pop_count = r.position();
        let n: u8 = r.get()?;
        if usize::from(n) > MAX_POPULATION_CUTS {
            return Err(DecodeError::Invalid);
        }
        let population = Vec::new();
        let mut pop_first = None;
        let mut pop_last: Option<u64> = None;
        for _ in 0..n {
            let raw = r.bytes(CUT_LEN)?;
            let e = u64::from_le_bytes(raw[..8].try_into().unwrap());
            if !e.is_multiple_of(REWARD_EPOCH_BLOCKS)
                || pop_last.is_some_and(|p| p.checked_add(REWARD_EPOCH_BLOCKS) != Some(e))
            {
                return Err(DecodeError::Invalid);
            }
            pop_first.get_or_insert(e);
            pop_last = Some(e);
        }
        if kind != method::ROOT_TAP_REWARD && pop_last.is_some_and(|last| last > cur) {
            return Ok(None);
        }
        let pause_at = r.position();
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
        let pause_len = r.position() - pause_at;
        let shared = k1::shared(&gosh, &ids);
        #[cfg(feature = "shellnet-hybrid")]
        let (shared, market_anchor) = if anchored_role(role) {
            let tail = r.bytes(shellnet_hybrid::ANCHOR_LEN)?;
            // The outer dispatcher already checked this exact immutable
            // prefix's complete anchor and native destination. Keep the
            // sequential layout/tail check and the original epoch/proposal
            // checks here, but do not derive the same identity a second time.
            let (active, anchor) = match checked_anchor.and_then(|a| a.for_prefix(raw)) {
                Some(checked) => checked,
                None => shellnet_hybrid::MarketAnchor::decode_tail(&gosh, &ids, ids_wire, tail)?,
            };
            if epoch_start < anchor.old_epoch_start
                || votes.proposals().map_err(|_| DecodeError::Invalid)?.next_id < anchor.old_next_id
            {
                return Err(DecodeError::Invalid);
            }
            (active, Some(anchor))
        } else {
            (shared, None)
        };
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(Some(Self {
            state: State {
                total_locked,
                vote_code,
                shared,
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
            },
            kind,
            epoch_at,
            reward_at,
            tap_count,
            tap_at,
            tap_rows,
            tap_change: None,
            prepared_tap: false,
            levels_at,
            locked_at,
            pop_count,
            pop_first,
            pop_last,
            pause_at,
            pause_len,
            removed_taps: Vec::new(),
            new_taps: Vec::new(),
            epoch_changed: false,
            pop_delta: PopulationDelta::default(),
        }))
    }

    /// Exactly advance_population's retained cut suffix and crossed boundaries.
    /// A cut created in this call always uses the previous aggregate levels.
    fn plan_population(&mut self, raw: &[u8], cur: u64) -> Result<()> {
        let start = match self.pop_last {
            Some(last) => last.checked_add(REWARD_EPOCH_BLOCKS).ok_or(status::FULL)?,
            None => self.state.epoch_start.min(cur),
        };
        let oldest = cur.saturating_sub(MINER_REWARD_DELAY);
        let old_count = usize::from(raw[self.pop_count]);
        let removed = self
            .pop_first
            .map_or(0, |first| {
                (oldest.saturating_sub(first) / REWARD_EPOCH_BLOCKS) as usize
            })
            .min(old_count);
        let new_start = start.max(oldest);
        let new_count = if new_start <= cur {
            ((cur - new_start) / REWARD_EPOCH_BLOCKS + 1) as usize
        } else {
            0
        };
        if old_count - removed + new_count > MAX_POPULATION_CUTS {
            return Err(status::MALFORMED);
        }
        if new_count > 0 && self.kind == method::ROOT_GET_TAP {
            let mut r = Reader::new(&raw[self.levels_at..self.levels_at + 8 * MAMABOARD_LEVELS]);
            for count in &mut self.state.levels {
                *count = r.get::<u64>().map_err(|_| status::MALFORMED)? as i64;
            }
        }
        self.pop_delta = PopulationDelta {
            removed,
            new_start: (new_count > 0).then_some(new_start),
            new_count,
            frozen_levels: (new_count > 0).then_some(self.state.levels),
        };
        Ok(())
    }

    fn cut(&self, raw: &[u8], epoch: u64) -> Result<PopulationCut> {
        if self.pop_delta.new_start.is_some_and(|start| {
            epoch >= start
                && (epoch - start).is_multiple_of(REWARD_EPOCH_BLOCKS)
                && (epoch - start) / REWARD_EPOCH_BLOCKS < self.pop_delta.new_count as u64
        }) {
            return Ok(PopulationCut {
                epoch,
                levels: self.state.levels,
            });
        }
        let first = self.pop_first.ok_or(status::CLOSED)?;
        let last = self.pop_last.ok_or(status::CLOSED)?;
        if epoch < first || epoch > last || !(epoch - first).is_multiple_of(REWARD_EPOCH_BLOCKS) {
            return Err(status::CLOSED);
        }
        let index = ((epoch - first) / REWARD_EPOCH_BLOCKS) as usize;
        if index < self.pop_delta.removed {
            return Err(status::CLOSED);
        }
        let at = self.pop_count + 1 + index * CUT_LEN;
        PopulationCut::from_bytes(&raw[at..at + CUT_LEN]).map_err(|_| status::MALFORMED)
    }

    fn create_tap(&mut self, raw: &[u8], out: &mut Out, me: Address, epoch: u64) -> Result<()> {
        let count = u16::from_le_bytes(raw[self.tap_count..self.tap_count + 2].try_into().unwrap())
            as usize;
        if count - self.removed_taps.len() + self.new_taps.len() >= MAX_TAP_EPOCHS {
            return Err(status::FULL);
        }
        let cut = self.cut(raw, epoch)?;
        let tap = TapEpoch::pending_from_cut(&self.state, &cut)?;
        self.state.prep_mode = true;
        epoch_event(out, me, &tap, true);
        self.new_taps.push(tap);
        Ok(())
    }

    /// The original get_tap sequence: freeze population, prune the oldest
    /// five (only if current epoch advances), create current then requested,
    /// add one checked counter. Preserve untouched original rows.
    fn record_tap(
        &mut self,
        out: &mut Out,
        input: &MessageInput<'_>,
        sender: Address,
        x: &TapInput,
        cur: u64,
    ) -> Result<()> {
        let raw = input.state;
        let me = addr(input.destination);
        self.plan_population(raw, cur)?;
        if self.state.epoch_start < cur {
            self.state.epoch_start = cur;
            self.epoch_changed = true;
            let old_limit = cur.saturating_sub(MINER_REWARD_DELAY);
            let mut oldest: Vec<&TapMeta> = self.tap_rows.iter().collect();
            oldest.sort_by_key(|r| r.epoch);
            for row in oldest.into_iter().take(5) {
                if row.epoch >= old_limit {
                    break;
                }
                self.removed_taps.push(row.at);
                epoch_event_values(out, me, row.epoch, row.basic, false);
            }
            self.removed_taps.sort_unstable();
            if !self.tap_rows.iter().any(|r| r.epoch == cur) {
                self.create_tap(raw, out, me, cur)?;
            }
        }
        if let Some(at) = self
            .tap_at
            .filter(|at| self.removed_taps.binary_search(at).is_err())
        {
            let at = at + 24 + 8 * usize::from(x.level);
            let old = u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
            self.tap_change = Some((at, add_tap(old, x.amount)?));
        } else {
            let index = match self.new_taps.iter().position(|t| t.epoch == x.epoch) {
                Some(index) => index,
                None => {
                    if x.epoch + MINER_REWARD_DELAY < self.state.epoch_start {
                        return Err(status::CLOSED);
                    }
                    self.create_tap(raw, out, me, x.epoch)?;
                    self.new_taps.len() - 1
                }
            };
            let count = &mut self.new_taps[index].taps[usize::from(x.level)];
            *count = add_tap(*count, x.amount)?;
        }
        tap_event(out, me, sender, x);
        Ok(())
    }

    // Keep the exact fixed-width iterator implementation measured by the
    // normal/retained SDK parity corpus; the slices are multiples of eight.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn patches(
        &self,
        raw: &[u8],
        changed_levels: Option<(usize, usize)>,
    ) -> Result<Vec<StatePatch>> {
        let mut patch = common::patch::Builder::new();
        if self.state.prep_mode && !prep_role(raw[0]) {
            #[cfg(feature = "shellnet-hybrid")]
            let role = if anchored_role(raw[0]) {
                ROLE_PROVIDER_PREP_ANCHORED
            } else {
                ROLE_PROVIDER_PREP_SHADOW
            };
            #[cfg(not(feature = "shellnet-hybrid"))]
            let role = ROLE_PROVIDER_PREP_SHADOW;
            patch.replace(0, 1, &[role]);
        }
        let reward = self.state.reward.to_bytes();
        patch.region(
            self.reward_at,
            &raw[self.reward_at..self.reward_at + reward.len()],
            &reward,
        );
        if self.epoch_changed {
            let epoch = self.state.epoch_start.to_le_bytes();
            patch.region(
                self.epoch_at,
                &raw[self.epoch_at..self.epoch_at + 8],
                &epoch,
            );
        }
        if !self.removed_taps.is_empty() || !self.new_taps.is_empty() {
            let old =
                u16::from_le_bytes(raw[self.tap_count..self.tap_count + 2].try_into().unwrap())
                    as usize;
            let count = u16::try_from(old - self.removed_taps.len() + self.new_taps.len())
                .map_err(|_| status::FULL)?;
            patch.region(
                self.tap_count,
                &raw[self.tap_count..self.tap_count + 2],
                &count.to_le_bytes(),
            );
        }
        let mut change = self.tap_change;
        for &at in &self.removed_taps {
            if let Some((pos, value)) = change.filter(|(pos, _)| *pos < at) {
                patch.region(pos, &raw[pos..pos + 8], &value.to_le_bytes());
                change = None;
            }
            patch.replace(at, TAP_LEN, &[]);
        }
        if let Some((pos, value)) = change {
            patch.region(pos, &raw[pos..pos + 8], &value.to_le_bytes());
        }
        if self.prepared_tap {
            let at = self.tap_at.ok_or(status::MALFORMED)? + B_OFFSET;
            let mut encoded = Vec::with_capacity(B_BYTES);
            for b in self.state.taps[0].coefficients {
                b.encode(&mut encoded);
            }
            patch.region(at, &raw[at..at + B_BYTES], &encoded);
        }
        for row in &self.new_taps {
            // Newly frozen rows are mostly zero: write the identical fixed
            // representation once without repeated growth/padded-zero writes.
            let mut encoded = vec![0; TAP_LEN];
            encoded[..8].copy_from_slice(&row.epoch.to_le_bytes());
            encoded[8..24].copy_from_slice(&row.basic_reward.to_le_bytes());
            for (slot, &count) in encoded[24..B_OFFSET].chunks_exact_mut(8).zip(&row.taps) {
                if count != 0 {
                    slot.copy_from_slice(&count.to_le_bytes());
                }
            }
            for (slot, &coefficient) in encoded[B_OFFSET..]
                .chunks_exact_mut(8)
                .zip(&row.coefficients)
            {
                if coefficient != 0 {
                    slot.copy_from_slice(&coefficient.to_le_bytes());
                }
            }
            patch.replace(self.levels_at, 0, &encoded);
        }
        if let Some((old, new)) = changed_levels {
            let first = old.min(new);
            let last = old.max(new);
            let at = self.levels_at + first * 8;
            let before = &raw[at..self.levels_at + (last + 1) * 8];
            // Every byte outside these checked words is unchanged. The same
            // region builder emits identical runs, including gaps between
            // the two words, without re-encoding all 97 counters.
            let mut levels = before.to_vec();
            for level in [old, new] {
                let offset = (level - first) * 8;
                levels[offset..offset + 8].copy_from_slice(&self.state.levels[level].to_le_bytes());
            }
            patch.region(at, before, &levels);
        }
        if self.kind != method::ROOT_GET_TAP {
            let locked = self.state.total_locked.to_le_bytes();
            patch.region(
                self.locked_at,
                &raw[self.locked_at..self.locked_at + locked.len()],
                &locked,
            );
        }
        let p = &self.pop_delta;
        if p.removed > 0 || p.new_count > 0 {
            let n = usize::from(raw[self.pop_count]);
            let count = u8::try_from(n - p.removed + p.new_count).map_err(|_| status::FULL)?;
            patch.region(
                self.pop_count,
                &raw[self.pop_count..self.pop_count + 1],
                &[count],
            );
            patch.replace(self.pop_count + 1, p.removed * CUT_LEN, &[]);
            if let Some(start) = p.new_start {
                // Every crossed cut in this operation holds the same frozen
                // counts. Only its leading epoch differs.
                let mut cut = Vec::with_capacity(CUT_LEN);
                0u64.encode(&mut cut);
                for count in p.frozen_levels.ok_or(status::MALFORMED)? {
                    (count as u64).encode(&mut cut);
                }
                for i in 0..p.new_count {
                    let epoch = start + i as u64 * REWARD_EPOCH_BLOCKS;
                    cut[..8].copy_from_slice(&epoch.to_le_bytes());
                    patch.replace(self.pop_count + 1 + n * CUT_LEN, 0, &cut);
                }
            }
        }
        let mut pause = Vec::new();
        if let Some(cap) = self.state.paused_reward_cap {
            pause.extend_from_slice(b"RPSE");
            cap.encode(&mut pause);
        }
        patch.region(
            self.pause_at,
            &raw[self.pause_at..self.pause_at + self.pause_len],
            &pause,
        );
        patch.finish(raw).ok_or(status::FULL)
    }
}

/// The current provider Root's same-DApp vote-funds return has no state
/// mutation. Use this checked borrowed layout only where its complete typed
/// decoding would preserve the original bytes. Any uncommon historical
/// layout or stricter hot-view rejection falls back to the original decoder.
pub(super) fn vote_funds_unchanged(
    input: &MessageInput<'_>,
    #[cfg(feature = "shellnet-hybrid")] checked_anchor: Option<
        &shellnet_hybrid::ValidatedAnchor<'_>,
    >,
) -> bool {
    input.state.len() <= MAX_ACCOUNT_DATA_BYTES
        && Hot::open(
            input.state,
            method::ROOT_VOTE_FUNDS,
            None,
            current_epoch(input.context.block_seq_no.into()),
            #[cfg(feature = "shellnet-hybrid")]
            checked_anchor,
        )
        .is_ok_and(|view| view.is_some())
}

pub(super) fn process(
    input: &MessageInput<'_>,
    minted: &mut u128,
    maintenance_balance: u128,
    #[cfg(feature = "shellnet-hybrid")] checked_anchor: Option<
        &shellnet_hybrid::ValidatedAnchor<'_>,
    >,
) -> Result<Option<MessageOutput>> {
    let m = input.message.method_id();
    if m == PREPARE_METHOD {
        return prepare(input).map(Some);
    }
    if !matches!(
        m,
        method::ROOT_GET_TAP
            | method::ROOT_LEVEL_TRANSITION
            | method::ROOT_INITIAL_JOIN
            | method::ROOT_TAP_REWARD
    ) || input.message.is_callback()
        || input.message.is_deploy()
        || input.state.len() > MAX_ACCOUNT_DATA_BYTES
    {
        return Ok(None);
    }
    let tap = if m == method::ROOT_GET_TAP {
        let Ok(x) = args::<TapInput>(input.message.body()) else {
            return Ok(None);
        };
        Some(x)
    } else {
        None
    };
    let claim = if m == method::ROOT_TAP_REWARD {
        let Ok(x) = RootClaim::decode(input.message.body()) else {
            return Ok(None);
        };
        Some(x)
    } else {
        None
    };
    let wanted = tap
        .as_ref()
        .map(|x| x.epoch)
        .or_else(|| claim.as_ref().map(|x| x.epoch));
    let cur = current_epoch(input.context.block_seq_no.into());
    let Some(mut view) = Hot::open(
        input.state,
        m,
        wanted,
        cur,
        #[cfg(feature = "shellnet-hybrid")]
        checked_anchor,
    )
    .map_err(|_| status::MALFORMED)?
    else {
        return Ok(None);
    };
    fee(input)?;
    let mut out = Out::new();
    let mut callback = None;
    let mut changed_levels = None;
    match m {
        method::ROOT_GET_TAP => {
            if !view.state.reward_configured {
                return Err(status::NOT_READY);
            }
            let sender = internal_caller(input, status::UNAUTHORIZED)?;
            let x = tap.unwrap();
            if root_tap_gate(&mut view.state, &mut out, input, sender, &x)? {
                view.record_tap(&mut out, input, sender, &x, cur)?;
                // At most one ordinary self message on creation. A lack
                // of free treasury does not refuse accepted work; eventual
                // claim can prepare the same frozen B synchronously.
                if !view.new_taps.is_empty() {
                    let fuel = prepare_fuel(&view.new_taps)?;
                    if maintenance_balance >= fuel + tee_market_api::DELIVERY_FEE {
                        let mut epochs: Vec<u64> = view.new_taps.iter().map(|t| t.epoch).collect();
                        epochs.sort_unstable();
                        out.send_with_fuel(
                            addr(input.destination),
                            PREPARE_METHOD,
                            Vec::new(),
                            epochs.to_body(),
                            fuel,
                        );
                    }
                }
            }
        }
        method::ROOT_INITIAL_JOIN => {
            if input.message.has_callback_request() {
                return Err(status::MALFORMED);
            }
            // Same initial join funding, identity and ordinary confirmation as
            // the complete path; only unrelated stored history is borrowed.
            if amount_of(input.message.extra(), SHELL_CURRENCY_ID)
                < tee_market_api::ROOT_FEE + tee_market_api::BOOSTS_INIT_ROUTE
                || amount_of(input.extra, SHELL_CURRENCY_ID) < tee_market_api::BOOSTS_INIT_ROUTE
            {
                return Err(status::NOT_COVERED);
            }
            let wallet_key: [u8; 32] = args(input.message.body())?;
            let sender = internal_caller(input, status::UNAUTHORIZED)?;
            view.plan_population(input.state, cur)?;
            view.state.population = vec![view.cut(input.state, cur)?];
            root_level(
                &mut view.state,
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
            changed_levels = Some((0, 0));
            let effective = cur.checked_add(REWARD_EPOCH_BLOCKS).ok_or(status::FULL)?;
            out.send_with_fuel(
                sender,
                method::BOOSTS_INITIAL_JOINED,
                Vec::new(),
                (effective, 0u8).to_body(),
                tee_market_api::BOOSTS_INIT_FUEL,
            );
        }
        method::ROOT_LEVEL_TRANSITION => {
            internal_caller(input, status::UNAUTHORIZED)?;
            let EpochLevelUpdate(x) = args(input.message.body())?;
            if !input.message.has_callback_request() {
                return Err(status::MALFORMED);
            }
            view.plan_population(input.state, cur)?;
            // The complete function now sees this exact already-frozen cut and
            // performs the original aggregate update/accounting/event logic.
            view.state.population = vec![view.cut(input.state, cur)?];
            root_level(&mut view.state, &mut out, input, x)?;
            changed_levels = Some((usize::from(x.old_level), usize::from(x.new_level)));
            let effective = cur.checked_add(REWARD_EPOCH_BLOCKS).ok_or(status::FULL)?;
            callback = Some((effective, x.new_level).to_body());
        }
        method::ROOT_TAP_REWARD => {
            if !view.state.reward_configured {
                return Err(status::NOT_READY);
            }
            let sender = internal_caller(input, status::UNAUTHORIZED)?;
            let was_pending = view.state.taps.first().is_some_and(TapEpoch::pending);
            *minted =
                root_tap_reward_decoded(&mut view.state, &mut out, input, sender, claim.unwrap())?;
            view.prepared_tap =
                was_pending && view.state.taps.first().is_some_and(|t| !t.pending());
        }
        _ => unreachable!(),
    }
    let mut output = out.finish_update(StateUpdate::DataPatchList(
        view.patches(input.state, changed_levels)?,
    ));
    if let Some(body) = callback {
        output.callback_result_body = body;
    }
    Ok(Some(output))
}

/// Own-funded preparation of at most two freshly created records. The actual
/// frozen normalized population is stored in each pending row, independent
/// of later pruning/cuts. If the record is gone or already prepared, no-op.
/// No reward/configuration/event change or mint is produced here.
fn prepare(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_callback()
        || input.message.is_deploy()
        || internal_caller(input, status::UNAUTHORIZED)? != addr(input.destination)
        || input.message.has_callback_request()
        || !input.message.extra().is_empty()
    {
        return Err(status::UNAUTHORIZED);
    }
    let epochs: Vec<u64> = args(input.message.body())?;
    if epochs.is_empty()
        || epochs.len() > 2
        || epochs.windows(2).any(|p| p[0] >= p[1])
        || epochs
            .iter()
            .any(|e| !e.is_multiple_of(REWARD_EPOCH_BLOCKS))
    {
        return Err(status::MALFORMED);
    }
    let raw = input.state;
    let mut r = Reader::new(raw);
    let role = r.get::<u8>().map_err(|_| status::MALFORMED)?;
    if !provider_role(role) {
        return Err(status::MALFORMED);
    }
    if !prep_role(role) {
        return Ok(Out::new().finish_update(StateUpdate::DataPatchList(Vec::new())));
    }
    r.bytes(32 + k1::IDS_LEN).map_err(|_| status::MALFORMED)?;
    r.get::<bool>().map_err(|_| status::MALFORMED)?;
    r.get::<RewardConfig>().map_err(|_| status::MALFORMED)?;
    r.get::<u64>().map_err(|_| status::MALFORMED)?;
    let n = usize::from(r.get::<u16>().map_err(|_| status::MALFORMED)?);
    if n > MAX_TAP_EPOCHS {
        return Err(status::MALFORMED);
    }
    let mut patch = common::patch::Builder::new();
    let mut ready = Vec::with_capacity(epochs.len());
    // Cache the already encoded B for an identical second frozen cut.
    let mut cache: Option<([i64; MAMABOARD_LEVELS], Vec<u8>)> = None;
    for _ in 0..n {
        let at = r.position();
        let bytes = r.bytes(TAP_LEN).map_err(|_| status::MALFORMED)?;
        let epoch = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        if !epochs.contains(&epoch) {
            continue;
        }
        // A self preparation reads only the stored frozen B slot: the tap
        // counters and basic reward remain byte-identical and need no decode.
        let original = &bytes[B_OFFSET..B_OFFSET + B_BYTES];
        let (words, tail) = original.as_chunks::<8>();
        debug_assert!(tail.is_empty() && words.len() == MAMABOARD_VECTOR_SIZE);
        if u64::from_le_bytes(words[MAMABOARD_VECTOR_SIZE - 1]) != TapEpoch::PENDING {
            continue;
        }
        if words[MAMABOARD_LEVELS..MAMABOARD_VECTOR_SIZE - 1]
            .iter()
            .any(|w| *w != [0; 8])
        {
            return Err(status::MALFORMED);
        }
        let mut levels = [0i64; MAMABOARD_LEVELS];
        for (dst, word) in levels.iter_mut().zip(words) {
            *dst = i64::try_from(u64::from_le_bytes(*word)).map_err(|_| status::MALFORMED)?;
        }
        if cache.as_ref().is_none_or(|(old, _)| old != &levels) {
            let mut encoded = Vec::with_capacity(B_BYTES);
            for b in coefficients(&levels) {
                b.encode(&mut encoded);
            }
            cache = Some((levels, encoded));
        }
        if !ready.contains(&epoch) {
            ready.push(epoch);
        }
        let encoded = &cache.as_ref().unwrap().1;
        if input.required_state_output_mode == StateOutputMode::FullReplace {
            // The final wrapper writes the whole state anyway; use the two
            // bounded B ranges directly instead of finding many tiny diffs.
            patch.replace(at + B_OFFSET, B_BYTES, encoded);
        } else {
            patch.region(at + B_OFFSET, original, encoded);
        }
    }
    let mut out = Out::new();
    if !ready.is_empty() {
        ready.sort_unstable();
        prepared_event(&mut out, addr(input.destination), &ready);
    }
    Ok(out.finish_update(StateUpdate::DataPatchList(
        patch.finish(raw).ok_or(status::FULL)?,
    )))
}

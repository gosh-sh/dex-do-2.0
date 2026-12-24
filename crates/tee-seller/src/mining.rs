//! B: the states of the mining contracts, as the contracts write them: the mining root, a
//! wallet's Boosts, a vote proposal, the mamaboard catalog and a Book's eligibility record.

use tee_market_api::{
    book::{Header, RetainedBookRecord},
    k1,
    mamaboard::{decode_series, series_of, CERTAIN_LEVEL, MAX_LEVEL, SERIES_BYTES, SERIES_LEVELS},
    migration::BoostsMigrationData,
    DecodeError, Hash, MiningVoteInit, Reader, RewardConfig, StreamCode, MAMABOARD_LEVELS,
    MAMABOARD_VECTOR_SIZE, MAX_BOOSTS_CODES, REWARD_EPOCH_BLOCKS, ROLE_BOOK, ROLE_BOOSTS,
    ROLE_MAMABOARD_CATALOG, ROLE_MINING_ROOT, ROLE_MINING_VOTE,
};

// The role byte of `mining_root::State` with the catalog ID in its K1 tuple.
const ROLE_CATALOG_MINING_ROOT: u8 = 12;
const HAS_VOTES: u8 = 0x80;
const HAS_ROOT_META: u8 = 0x40;
const TAP_EPOCH_BYTES: usize = 8 + 16 + 8 * (MAMABOARD_LEVELS + MAMABOARD_VECTOR_SIZE);

/// B §5: the 1000-block mining epoch of a block's seq_no.
pub fn epoch_of(seq_no: u64) -> u64 {
    seq_no - seq_no % REWARD_EPOCH_BLOCKS
}

/// B §5: one admission of a provider to the mining list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// The provider id, SHA-256 of its canonical endpoint.
    pub endpoint: Hash,
    pub admitted_epoch: u64,
    /// The witnessed admission time; `u32::MAX` before one.
    admitted_at: u32,
    /// The first epoch without the provider and the witnessed removal time.
    removed: Option<(u64, u32)>,
}

impl Window {
    pub fn removed_epoch(&self) -> Option<u64> {
        self.removed.map(|(epoch, _)| epoch)
    }
}

/// The mining root's state.
pub struct Root<'a> {
    pub reward: RewardConfig,
    /// The tap epoch records.
    epochs: &'a [u8],
    /// Every admission, oldest first.
    pub windows: Vec<Window>,
    gated_from: Option<u64>,
    /// The accepted Boosts codes, each with its first epoch.
    codes: Vec<(Hash, u64)>,
}

impl<'a> Root<'a> {
    pub fn read(state: &'a [u8]) -> Result<Self, DecodeError> {
        // The vote section follows the fixed root fields and variable tap epochs.
        let mut root = Reader::new(state);
        let role: u8 = root.get()?;
        let has_meta = role & HAS_ROOT_META != 0;
        let ids_len = match role & !HAS_ROOT_META {
            role if role == ROLE_MINING_ROOT | HAS_VOTES => k1::LEGACY_IDS_LEN,
            role if role == ROLE_CATALOG_MINING_ROOT | HAS_VOTES => k1::IDS_LEN,
            _ => return Err(DecodeError::Invalid),
        };
        root.bytes(32 + k1::LEGACY_IDS_LEN)?;
        if ids_len == k1::IDS_LEN && root.get::<Hash>()? == [0; 32] {
            return Err(DecodeError::Invalid);
        }
        if has_meta {
            root.get::<Hash>()?;
        }
        root.get::<bool>()?;
        let reward = root.get()?;
        root.get::<u64>()?;
        let taps: u16 = root.get()?;
        let epochs = root.bytes(usize::from(taps) * TAP_EPOCH_BYTES)?;
        root.bytes(MAMABOARD_LEVELS * 8)?;
        let len: u32 = root.get()?;
        let mut votes = Reader::new(root.bytes(len as usize)?);

        let mut windows = Vec::new();
        for _ in 0..votes.get::<u32>()? {
            let (endpoint, admitted_epoch, admitted_at) =
                (votes.get()?, votes.get()?, votes.get()?);
            let removed = match (votes.get::<Option<u64>>()?, votes.get::<Option<u32>>()?) {
                (Some(epoch), Some(at)) => Some((epoch, at)),
                (None, None) => None,
                _ => return Err(DecodeError::Invalid),
            };
            windows.push(Window {
                endpoint,
                admitted_epoch,
                admitted_at,
                removed,
            });
        }
        let gated_from = votes.get()?;
        let proposals: u32 = votes.get()?;
        votes.bytes(proposals as usize)?;
        let mut codes = Vec::new();
        if !votes.is_empty() {
            let count = usize::from(votes.get::<u8>()?);
            if !(1..=MAX_BOOSTS_CODES).contains(&count) {
                return Err(DecodeError::Invalid);
            }
            for _ in 0..count {
                codes.push((votes.get()?, votes.get()?));
                votes.get::<u32>()?;
            }
        }
        if !votes.is_empty() {
            return Err(DecodeError::Invalid);
        }
        read_root_tail(&mut root, has_meta)?;
        Ok(Self {
            reward,
            epochs,
            windows,
            gated_from,
            codes,
        })
    }

    /// Whether the provider is on the list, possibly from the next epoch on.
    pub fn listed(&self, endpoint: &Hash) -> bool {
        let newest = self.windows.iter().rev().find(|w| w.endpoint == *endpoint);
        newest.is_some_and(|w| w.removed.is_none())
    }

    /// Whether work of the provider in `epoch` counts.
    pub fn eligible(&self, endpoint: &Hash, epoch: u64) -> bool {
        self.windows.iter().any(|w| {
            w.endpoint == *endpoint
                && w.admitted_epoch <= epoch
                && w.removed.is_none_or(|(removed, _)| epoch < removed)
        })
    }

    /// Whether work that a Boosts of `code` recorded in `epoch` counts.
    pub fn accepts(&self, code: &Hash, epoch: u64) -> bool {
        if *code == [0; 32] {
            return epoch < self.gated_from.unwrap_or(0);
        }
        self.codes
            .iter()
            .any(|(listed, from)| listed == code && epoch >= *from)
    }

    /// The count of list changes, which names the version a Book holds.
    pub fn changes(&self) -> u64 {
        let changes = |w: &Window| 1 + u64::from(w.removed.is_some());
        self.windows.iter().map(changes).sum()
    }

    /// The NACKL that the root mints for `work` (`mining_root.tap_reward`): zero for work it does
    /// not count, `None` where the root refuses the claim.
    pub fn reward_of(&self, work: &Work) -> Option<u128> {
        let record = self
            .epochs
            .as_chunks::<TAP_EPOCH_BYTES>()
            .0
            .iter()
            .find(|record| record[..8] == work.epoch.to_le_bytes());
        let (Some(record), true) = (record, self.accepts(&work.code, work.epoch)) else {
            return Some(0);
        };
        let mut record = Reader::new(&record[8..]);
        let basic: u128 = record.get().ok()?;
        let mut taps = [0u64; MAMABOARD_LEVELS];
        for tap in &mut taps {
            *tap = record.get().ok()?;
        }
        let mut coefficients = [0u64; MAMABOARD_VECTOR_SIZE];
        for coefficient in &mut coefficients {
            *coefficient = record.get().ok()?;
        }
        let total = taps
            .iter()
            .zip(&coefficients)
            .try_fold(0i128, |sum, (tap, b)| {
                sum.checked_add(i128::from(*tap).checked_mul(i128::from(*b))?)
            })?;
        let legacy =
            |p: &Portion| p.provider == [0; 32] && work.epoch < self.gated_from.unwrap_or(0);
        work.portions
            .iter()
            .filter(|p| legacy(p) || self.eligible(&p.provider, work.epoch))
            .filter(|_| total != 0)
            .try_fold(0u128, |sum, p| {
                let share = i128::from(basic as u64)
                    .checked_mul(i128::from(p.amount as u64))?
                    .checked_mul(i128::from(coefficients[usize::from(p.level)]))?
                    / total;
                sum.checked_add(share as u128)
            })
    }
}

pub(crate) fn covers_idle_interval(state: &[u8], endpoint: &Hash, from: u64, through: u64) -> bool {
    from < through
        && Root::read(state).is_ok_and(|root| {
            root.windows.iter().any(|w| {
                w.endpoint == *endpoint
                    && w.admitted_at != u32::MAX
                    && from >= u64::from(w.admitted_at)
                    && w.removed.is_none_or(|(_, at)| through <= u64::from(at))
            })
        })
}

fn read_root_tail(root: &mut Reader<'_>, has_meta: bool) -> Result<(), DecodeError> {
    if has_meta || root.peek(4) == Some(b"FACT") {
        if root.bytes(4)? != b"FACT" {
            return Err(DecodeError::Invalid);
        }
        root.get::<StreamCode>()?;
    }
    if has_meta || root.peek(4) == Some(b"LOCK") {
        if root.bytes(4)? != b"LOCK" {
            return Err(DecodeError::Invalid);
        }
        root.get::<u128>()?;
    }
    if has_meta && !root.is_empty() {
        return Err(DecodeError::Invalid);
    }
    // Historical Roots could end with a minter address and a reward queue or owed list.
    if !root.is_empty() {
        root.bytes(64)?;
    }
    if !root.is_empty() {
        let count = usize::from(root.get::<u16>()?);
        if count == 0 {
            let owed = usize::from(root.get::<u16>()?);
            if owed == 0 {
                return Err(DecodeError::Invalid);
            }
            root.bytes(owed * (64 + 16))?;
        } else {
            root.bytes(count * (64 + 16 + 8 + 2))?;
            if matches!(root.peek(1), Some([1 | 2])) {
                root.bytes(1)?;
            }
        }
    }
    if !root.is_empty() {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}

/// One accepted portion of paid work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Portion {
    pub level: u8,
    pub amount: u128,
    /// The provider id; zero for work from before the provider was carried.
    pub provider: Hash,
}

/// The work of one mining epoch and the Boosts code that recorded it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    pub epoch: u64,
    pub code: Hash,
    pub portions: Vec<Portion>,
}

/// NACKL that a Boosts committed to one side of a proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ballot {
    pub id: u64,
    pub choice: u8,
    pub amount: u128,
}

/// A vote, a proposal (id 0) or a reclaim that Boosts sent and has no recorded answer of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingBallot {
    pub ballot: Ballot,
    pub reclaim: bool,
    /// The proposal or the root refused it: the NACKL is where it was before.
    pub refused: bool,
    /// The native handler of the answer, unique among the pending ones.
    pub handler: u64,
}

/// The phase of a Boosts created in the migration mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Migration {
    /// The root published no Boost public key when Boosts last looked.
    AwaitingKey,
    /// The signed record of the migration service is still to come.
    AwaitingRecord,
    /// The record waits until Boosts holds its `required_nackl`.
    AwaitingNackl(BoostsMigrationData),
    Active(BoostsMigrationData),
    Cancelled,
}

/// The state of a wallet's Boosts.
pub struct Boosts {
    /// The Boosts units that buy levels.
    pub balance: u128,
    pub level: u8,
    /// The recognized NACKL, which votes.
    pub locked: u128,
    /// The previous and the current epoch's unclaimed work.
    pub work: [Work; 2],
    /// Advanced on every withdrawal and failed level attempt.
    pub generation: u32,
    pub ballots: Vec<Ballot>,
    pub pending: Vec<PendingBallot>,
    pub migration: Option<Migration>,
}

impl Boosts {
    pub fn read(state: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(state);
        if r.get::<u8>()? != ROLE_BOOSTS {
            return Err(DecodeError::Invalid);
        }
        // The wallet, the root, the offer and deal counts, and the idle accrual.
        r.bytes(2 * 64 + 4 + 4 + 8 + 16)?;
        let (balance, level, locked) = (r.get()?, r.get()?, r.get()?);
        if level > MAX_LEVEL {
            return Err(DecodeError::Invalid);
        }
        r.get::<Option<Hash>>()?; // The wallet key.
        r.get::<Option<u8>>()?; // The level the root counts.
        r.get::<Option<([u8; 32], (u8, u32))>>()?; // The retired commit.
        let (epoch, previous) = (r.get()?, r.get()?);
        let current = read_work(&mut r, epoch)?;
        let work = [read_work(&mut r, previous)?, current];
        r.bytes(64)?; // The catalog.
        let purchases: u8 = r.get()?;
        r.bytes(usize::from(purchases) * (1 + 16 + 8))?;
        let generation = r.get()?;
        if r.get::<bool>()? {
            r.bytes(4 + 1 + 16 + 8 + 1)?; // The last failed attempt.
        }
        r.get::<u64>()?; // The idle time already credited.
        let (mut ballots, mut pending) = (Vec::new(), Vec::new());
        if r.peek(4) == Some(&[0xff; 4]) {
            r.bytes(4)?;
            for _ in 0..r.get::<u16>()? {
                ballots.push(read_ballot(&mut r)?);
            }
            for _ in 0..r.get::<u16>()? {
                let (ballot, kind, handler) = (read_ballot(&mut r)?, r.get::<u8>()?, r.get()?);
                if kind > 3 {
                    return Err(DecodeError::Invalid);
                }
                pending.push(PendingBallot {
                    ballot,
                    reclaim: kind & 1 == 1,
                    refused: kind & 2 == 2,
                    handler,
                });
            }
        }
        if r.remaining() == 36 {
            r.bytes(36)?; // A retired withdrawal suffix.
        }
        let migration = if r.is_empty() {
            None
        } else {
            if r.bytes(4)? != b"MIG1" {
                return Err(DecodeError::Invalid);
            }
            r.get::<Hash>()?; // The service key.
            let phase: u8 = r.get()?;
            Some(match phase {
                2 => Migration::AwaitingNackl(r.get()?),
                3 => Migration::Active(r.get()?),
                _ => {
                    r.bytes(r.remaining())?;
                    match phase {
                        1 => Migration::AwaitingRecord,
                        4 => Migration::Cancelled,
                        5 => Migration::AwaitingKey,
                        _ => return Err(DecodeError::Invalid),
                    }
                }
            })
        };
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(Self {
            balance,
            level,
            locked,
            work,
            generation,
            ballots,
            pending,
            migration,
        })
    }

    /// The work that a claim in the epoch `current` sends to the root: of every finished epoch
    /// before the previous one.
    pub fn due(&self, current: u64) -> impl Iterator<Item = &Work> {
        self.work.iter().filter(move |work| {
            !work.portions.is_empty() && work.epoch + REWARD_EPOCH_BLOCKS < current
        })
    }

    /// The votes to take back: the recorded ones, and those whose reclaim was refused.
    pub fn ballots(&self) -> impl Iterator<Item = &Ballot> {
        let kept = self.pending.iter().filter(|p| p.refused && p.reclaim);
        self.ballots.iter().chain(kept.map(|p| &p.ballot))
    }
}

fn read_work(r: &mut Reader<'_>, epoch: u64) -> Result<Work, DecodeError> {
    const PROVIDER: u16 = 0x8000;
    const CODE: u16 = 0x4000;
    let count: u16 = r.get()?;
    let code = if count & CODE != 0 { r.get()? } else { [0; 32] };
    let mut portions = Vec::new();
    for _ in 0..count & !(PROVIDER | CODE) {
        let (level, amount) = (r.get()?, r.get()?);
        if level > MAX_LEVEL {
            return Err(DecodeError::Invalid);
        }
        portions.push(Portion {
            level,
            amount,
            provider: if count & PROVIDER != 0 {
                r.get()?
            } else {
                [0; 32]
            },
        });
    }
    Ok(Work {
        epoch,
        code,
        portions,
    })
}

fn read_ballot(r: &mut Reader<'_>) -> Result<Ballot, DecodeError> {
    let id = r.get()?;
    r.bytes(64)?; // The proposal's address.
    let choice = r.get()?;
    let (locked, free): (u128, u128) = (r.get()?, r.get()?);
    Ok(Ballot {
        id,
        choice,
        amount: locked.checked_add(free).ok_or(DecodeError::Invalid)?,
    })
}

/// The state of one proposal contract.
pub struct Proposal {
    pub terms: MiningVoteInit,
    pub yes: u128,
    pub no: u128,
    /// The result went to the root; the votes can be taken back.
    pub result_sent: bool,
}

impl Proposal {
    pub fn read(state: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(state);
        if r.get::<u8>()? != ROLE_MINING_VOTE {
            return Err(DecodeError::Invalid);
        }
        let terms = r.get()?;
        r.get::<u64>()?; // The proposal id.
        let (yes, no) = (r.get()?, r.get()?);
        r.get::<u128>()?; // The NACKL held.
        r.get::<bool>()?; // Decided.
        r.get::<bool>()?; // Awaiting the population.
        r.get::<u64>()?; // The callback attempt.
        r.get::<Option<u128>>()?; // The population.
        let result_sent = r.get()?;
        r.get::<bool>()?; // Awaiting the root's result.
        r.get::<bool>()?; // The root applied the result.
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(Self {
            terms,
            yes,
            no,
            result_sent,
        })
    }
}

/// B §3: the price in Boosts units of the `levels` levels after `level` in the catalog's state;
/// `None` for levels that one call does not buy.
pub fn level_price(catalog: &[u8], level: u8, levels: u8) -> Option<u128> {
    let series = catalog
        .strip_prefix(&[ROLE_MAMABOARD_CATALOG])?
        .get(32 + 1..)?;
    let last = level.checked_add(levels).filter(|_| levels > 0)?;
    // Above the certain levels a call buys one level, and no call crosses into them.
    if last > CERTAIN_LEVEL && (level < CERTAIN_LEVEL || levels > 1) {
        return None;
    }
    (level + 1..=last).try_fold(0u128, |sum, number| {
        let of = series_of(number);
        let at = usize::from(of - 1) * SERIES_BYTES;
        let terms = decode_series(of, series.get(at..at + SERIES_BYTES)?)?;
        let (price, chance, _) = terms[usize::from((number - 1) % SERIES_LEVELS)];
        (chance > 0).then_some(sum + u128::from(price))
    })
}

/// B §5: the version of the mining list that a Book holds whole; `None` before one, and while
/// it reads or missed a change.
pub fn book_list(state: &[u8]) -> Result<Option<u64>, DecodeError> {
    let Some((&ROLE_BOOK, raw)) = state.split_first() else {
        return Err(DecodeError::Invalid);
    };
    let records = raw
        .get(Header::decode_control(raw)?.state_len()?..)
        .ok_or(DecodeError::Truncated)?;
    for record in records.chunks(RetainedBookRecord::LEN) {
        if let RetainedBookRecord::EligibilitySync {
            seq,
            stale,
            reading,
            ..
        } = RetainedBookRecord::read(record)?
        {
            return Ok((!stale && reading.is_none()).then_some(seq));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tee_market_api::Encode;

    const ENDPOINT: [u8; 32] = [7; 32];

    fn root_state(catalog: bool, windows: &[(u32, Option<u32>)]) -> Vec<u8> {
        let (role, ids_len) = if catalog {
            (ROLE_CATALOG_MINING_ROOT, k1::IDS_LEN)
        } else {
            (ROLE_MINING_ROOT, k1::LEGACY_IDS_LEN)
        };
        let mut root = vec![role | HAS_VOTES];
        root.extend(vec![1; 32 + ids_len]);
        true.encode(&mut root);
        RewardConfig::genesis(0).encode(&mut root);
        0u64.encode(&mut root);
        1u16.encode(&mut root);
        root.extend(vec![0; TAP_EPOCH_BYTES + MAMABOARD_LEVELS * 8]);

        let mut votes = (windows.len() as u32).to_bytes();
        for &(from, through) in windows {
            ENDPOINT.encode(&mut votes);
            1_000u64.encode(&mut votes);
            from.encode(&mut votes);
            through.map(|_| 2_000u64).encode(&mut votes);
            through.encode(&mut votes);
        }
        Some(0u64).encode(&mut votes);
        0u32.encode(&mut votes);
        (votes.len() as u32).encode(&mut root);
        root.extend(votes);
        root
    }

    #[test]
    fn b2_current_root_witnesses_default_and_configured_state() {
        use common::avm;
        use common::testing::{self, Call};
        use mining_root::{vote::Listed, MiningRoot, State};
        use tee_market_api::RootStart;

        let default = testing::shared();
        let start = RootStart {
            reward: RewardConfig::genesis(5),
            locked_nackl: 0,
        };
        for configured in [None, Some(&start)] {
            let shared = k1::root_shared(&default.gosh, &default.ids, configured);
            let root = k1::mining_root(&shared);
            let call = Call::new(
                avm(root),
                avm_contract_sdk::Caller::Internal(avm(k1::multisig(&shared))),
                0,
                testing::envelope(
                    shared.ids.packages.mining_root,
                    shared.gosh,
                    k1::MINING_ROOT_SALT,
                    &k1::root_init(&shared, configured),
                ),
                10,
            );
            let bytes = testing::state(&testing::init::<MiningRoot>(call));
            let mut state = State::from_bytes(&bytes).unwrap();
            assert_eq!(state.shared.root_account, shared.root_account);
            state.votes.listed.push(Listed {
                endpoint: ENDPOINT,
                admitted_epoch: 1000,
                admitted_at: 10,
                removed: Some((2000, 20)),
            });
            let bytes = state.to_bytes();
            assert!(
                covers_idle_interval(&bytes, &ENDPOINT, 10, 20),
                "configured: {configured:?}"
            );
            assert!(!covers_idle_interval(&bytes, &ENDPOINT, 10, 21));
            assert!(!covers_idle_interval(
                &bytes[..bytes.len() - 1],
                &ENDPOINT,
                10,
                20,
            ));
            let mut damaged = bytes;
            damaged[0] |= 0x20;
            assert!(!covers_idle_interval(&damaged, &ENDPOINT, 10, 20));
        }
    }

    #[test]
    fn b2_only_a_wholly_covered_interval_of_the_endpoint_is_eligible() {
        for catalog in [false, true] {
            let state = root_state(catalog, &[(10, Some(20)), (30, None)]);
            assert!(covers_idle_interval(&state, &ENDPOINT, 10, 20));
            assert!(covers_idle_interval(&state, &ENDPOINT, 30, 40));
            assert!(!covers_idle_interval(&state, &ENDPOINT, 9, 20));
            assert!(!covers_idle_interval(&state, &ENDPOINT, 19, 21));
            assert!(!covers_idle_interval(&state, &ENDPOINT, 15, 35));
            assert!(!covers_idle_interval(&state, &[8; 32], 10, 20));
        }
    }

    #[test]
    fn b2_unwitnessed_or_missing_eligibility_gives_no_credit() {
        let state = root_state(true, &[(u32::MAX, None)]);
        assert!(!covers_idle_interval(&state, &ENDPOINT, 10, 20));
        let state = root_state(true, &[(10, None)]);
        assert!(!covers_idle_interval(
            &state[..state.len() - 1],
            &ENDPOINT,
            10,
            20
        ));
        assert!(!covers_idle_interval(&state, &ENDPOINT, 10, 10));
        let mut before_votes = state;
        before_votes[0] &= !HAS_VOTES;
        assert!(!covers_idle_interval(&before_votes, &ENDPOINT, 10, 20));
    }
}

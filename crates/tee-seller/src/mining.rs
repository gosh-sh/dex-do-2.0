//! B: the states of the mining contracts, as the contracts write them: the mining root, a
//! wallet's Boosts, a vote proposal and the mamaboard catalog; and the admissions of a provider,
//! as its own account records them in its events.

use crate::{Chain, Event};
use tee_market_api::{
    book::{header_len, read_offer, Header, OFFER_DATA, OFFER_LEN},
    k1,
    mamaboard::{decode_series, series_of, CERTAIN_LEVEL, MAX_LEVEL, SERIES_BYTES, SERIES_LEVELS},
    migration::BoostsMigrationData,
    provider_admission::{
        Admission, AdmissionHistory, ObservedAdmission, EVENT_NAME, FIELD_NAME, MAX_EVENTS,
        PROVIDER_ELIGIBILITY_PACKAGE,
    },
    provider_code_approval::{Approval, Snapshot},
    Decode, DecodeError, Hash, MiningVoteInit, Reader, RewardConfig, Shared, StreamCode,
    MAMABOARD_LEVELS, MAMABOARD_VECTOR_SIZE, MAX_BOOSTS_CODES, REWARD_EPOCH_BLOCKS, ROLE_BOOK,
    ROLE_BOOSTS, ROLE_MAMABOARD_CATALOG, ROLE_MINING_VOTE,
};

// The role byte of `mining_root::State`.
const ROLE_MINING_ROOT: u8 = 12;
const PENDING_SNAPSHOT: u8 = 0xee;
const HAS_VOTES: u8 = 0x80;
const PROVIDER_ACCOUNTS: u8 = 0x40;
/// K1: set in both roles of a Root that kept its account and changed to a fresh market.
const ANCHORED: u8 = 0x10;
/// That record: "ANCH", the package ids and the Root account of the fresh market, then the facts of
/// the change.
const ANCHOR_BYTES: usize = 4 + k1::IDS_LEN + 32 + 45;
// The open provider transitions that end this state: their records and the footer that counts them.
const TRANSITION_BYTES: usize = 291;
const TRANSITIONS_FOOTER: usize = 30;
const TAP_EPOCH_BYTES: usize = 8 + 16 + 8 * (MAMABOARD_LEVELS + MAMABOARD_VECTOR_SIZE);

/// B §5: the 1000-block mining epoch of a block's seq_no.
pub fn epoch_of(seq_no: u64) -> u64 {
    seq_no - seq_no % REWARD_EPOCH_BLOCKS
}

/// The mining root's state.
pub struct Root<'a> {
    pub reward: RewardConfig,
    /// Whether the reward parameters were set. Before that `reward` holds no parameters and the
    /// root counts no work.
    pub reward_configured: bool,
    /// The tap epoch records.
    epochs: &'a [u8],
    /// The accepted Boosts codes, as the root also publishes them in its event.
    codes: Snapshot,
}

fn read_coefficients(reader: &mut Reader<'_>) -> Result<[u64; MAMABOARD_VECTOR_SIZE], DecodeError> {
    let mut values = [0; MAMABOARD_VECTOR_SIZE];
    for value in &mut values {
        *value = reader.get()?;
    }
    Ok(values)
}

/// B5: the last word marks an unprepared population snapshot in mining_root::TapEpoch.
fn pending_counts(
    values: &[u64; MAMABOARD_VECTOR_SIZE],
) -> Result<[i64; MAMABOARD_LEVELS], DecodeError> {
    if values[MAMABOARD_LEVELS..MAMABOARD_VECTOR_SIZE - 1]
        .iter()
        .any(|v| *v != 0)
    {
        return Err(DecodeError::Invalid);
    }
    let mut counts = [0; MAMABOARD_LEVELS];
    for (count, value) in counts.iter_mut().zip(values) {
        *count = i64::try_from(*value).map_err(|_| DecodeError::Invalid)?;
    }
    Ok(counts)
}

impl<'a> Root<'a> {
    /// The state of the mining root of `market`. A Root that serves another market is refused.
    pub fn read(state: &'a [u8], market: &Shared) -> Result<Self, DecodeError> {
        let (state, footer) = state
            .split_last_chunk::<TRANSITIONS_FOOTER>()
            .ok_or(DecodeError::Truncated)?;
        let mut footer = Reader::new(footer);
        if footer.bytes(4)? != b"PJ02" {
            return Err(DecodeError::Invalid);
        }
        let transitions = usize::from(footer.get::<u16>()?) * TRANSITION_BYTES;
        let state = state.len().checked_sub(transitions).map(|at| &state[..at]);
        // The vote section follows the fixed root fields and variable tap epochs.
        let mut state = state.ok_or(DecodeError::Truncated)?;
        let mut role = *state.first().ok_or(DecodeError::Truncated)?;
        if role & ANCHORED != 0 {
            let anchor;
            (state, anchor) = state
                .split_last_chunk::<ANCHOR_BYTES>()
                .ok_or(DecodeError::Truncated)?;
            let mut anchor = Reader::new(anchor);
            if anchor.bytes(4)? != b"ANCH"
                || anchor.bytes(k1::IDS_LEN)? != k1::ids_bytes(&market.ids)
                || anchor.get::<Hash>()? != market.root_account
            {
                return Err(DecodeError::Invalid);
            }
            role &= !ANCHORED;
        }
        let mut root = Reader::new(state);
        root.get::<u8>()?;
        if role != (ROLE_MINING_ROOT | HAS_VOTES | PROVIDER_ACCOUNTS) && role != PENDING_SNAPSHOT {
            return Err(DecodeError::Invalid);
        }
        root.bytes(32 + k1::IDS_LEN)?;
        root.get::<bool>()?;
        let reward: RewardConfig = root.get()?;
        root.get::<u64>()?;
        let taps: u16 = root.get()?;
        let epochs = root.bytes(usize::from(taps) * TAP_EPOCH_BYTES)?;
        for record in epochs.as_chunks::<TAP_EPOCH_BYTES>().0 {
            let mut reader = Reader::new(&record[TAP_EPOCH_BYTES - 8 * MAMABOARD_VECTOR_SIZE..]);
            let weights = read_coefficients(&mut reader)?;
            if weights[MAMABOARD_VECTOR_SIZE - 1] == u64::MAX
                && (role != PENDING_SNAPSHOT || pending_counts(&weights).is_err())
            {
                return Err(DecodeError::Invalid);
            }
        }
        root.bytes(MAMABOARD_LEVELS * 8)?;
        let len: u32 = root.get()?;
        let mut votes = Reader::new(root.bytes(len as usize)?);

        // The list of providers is in their own accounts.
        if votes.get::<u32>()? != 0 {
            return Err(DecodeError::Invalid);
        }
        let proposals: u32 = votes.get()?;
        votes.bytes(proposals as usize)?;
        let mut approvals = Vec::new();
        if !votes.is_empty() {
            let count = usize::from(votes.get::<u8>()?);
            if !(1..=MAX_BOOSTS_CODES).contains(&count) {
                return Err(DecodeError::Invalid);
            }
            for _ in 0..count {
                approvals.push(Approval {
                    code: votes.get()?,
                    from_epoch: votes.get()?,
                    from_time: votes.get()?,
                });
            }
        }
        if !votes.is_empty() {
            return Err(DecodeError::Invalid);
        }
        let reward_configured = read_root_tail(&mut root, &reward)?;
        Ok(Self {
            reward,
            reward_configured,
            epochs,
            codes: Snapshot { approvals },
        })
    }

    /// U3: the Boosts code that the market uses now, the one accepted last, and its first epoch.
    pub fn current_code(&self) -> Option<(Hash, u64)> {
        let codes = self.codes.approvals.iter();
        let codes = codes.map(|code| (code.code, code.from_epoch));
        codes.max_by_key(|(_, from)| *from)
    }

    /// Whether work that a Boosts of `code` recorded in `epoch` counts.
    pub fn accepts(&self, code: &Hash, epoch: u64) -> bool {
        self.codes.accepts_paid(code, epoch)
    }

    /// The NACKL that the root mints for `work` (`mining_root.tap_reward`): zero for work it does
    /// not count, `None` where the root refuses the claim. Boosts recorded only the work of
    /// admitted providers.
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
        let mut coefficients = read_coefficients(&mut record).ok()?;
        if coefficients[MAMABOARD_VECTOR_SIZE - 1] == u64::MAX {
            let counts = pending_counts(&coefficients).ok()?;
            coefficients.copy_from_slice(&mining_root::coefficients(&counts));
        }
        let total = taps
            .iter()
            .zip(&coefficients)
            .try_fold(0i128, |sum, (tap, b)| {
                sum.checked_add(i128::from(*tap).checked_mul(i128::from(*b))?)
            })?;
        work.portions
            .iter()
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

/// B1, P19: a truncated or undecodable table cannot prove removal.
pub(crate) fn offer_absent(data: &[u8], wallet: &[u8; 64], endpoint: &Hash) -> bool {
    let Some(book) = data.strip_prefix(&[ROLE_BOOK]) else {
        return false;
    };
    let Ok(header) = Header::decode_control(book) else {
        return false;
    };
    let Ok(start) = header_len(book) else {
        return false;
    };
    let Some(records) = book.get(start..) else {
        return false;
    };
    let count = header.offers as usize;
    let records = records.as_chunks::<OFFER_LEN>().0;
    records.get(..count).is_some_and(|records| {
        records.iter().all(|row| {
            row[OFFER_DATA..OFFER_DATA + 64] != *wallet
                || read_offer(row).is_ok_and(|offer| offer.provider_id != *endpoint)
        })
    })
}

/// B §2, §3: whether the Book's state `book` holds the version `signed_at` of this offer as
/// eligible, and when it stored it. None while the state is of another version.
pub fn stored_version(
    book: &[u8],
    wallet: &[u8; 64],
    endpoint: &Hash,
    signed_at: u64,
) -> Option<(bool, u64)> {
    let book = book.strip_prefix(&[ROLE_BOOK])?;
    let offers = Header::decode_control(book).ok()?.offers as usize;
    let records = book
        .get(header_len(book).ok()?..)?
        .as_chunks::<OFFER_LEN>()
        .0;
    let records = records.iter().take(offers);
    let own = records.filter(|record| record[OFFER_DATA..OFFER_DATA + 64] == *wallet);
    let version = own
        .filter_map(|record| read_offer(record).ok())
        .find(|offer| offer.provider_id == *endpoint && offer.signed_at == signed_at)?;
    Some((version.eligible, version.stored_at))
}

/// B §5: the admissions and removals of a provider, oldest first, each at the chain time of its
/// event in the provider's own account; empty for one that was never admitted. An error while
/// the events cannot be read or one between two others is missing.
pub async fn admissions<C: Chain + ?Sized>(
    chain: &C,
    market: &Shared,
    provider: &Hash,
) -> Result<Vec<ObservedAdmission>, String> {
    let root = k1::mining_root(market);
    let account = k1::provider_eligibility(&root, &PROVIDER_ELIGIBILITY_PACKAGE, provider);
    let events = chain.account_events(account.0, EVENT_NAME, 0, None).await?;
    let history: Option<Vec<_>> = events.iter().map(admission).collect();
    let history = history.ok_or("a provider event has another form")?;
    let whole = |events| AdmissionHistory::new(*provider, events, u64::MAX).is_ok();
    if !history.chunks(1).chain(history.windows(2)).all(whole) {
        return Err("the events of a provider do not follow each other".into());
    }
    Ok(history)
}

fn admission(event: &Event) -> Option<ObservedAdmission> {
    let bytes = hex::decode(event.data[FIELD_NAME].as_str()?).ok()?;
    Some(ObservedAdmission {
        admission: Admission::from_bytes(&bytes).ok()?,
        time: event.block_time.try_into().ok()?,
    })
}

/// Whether the provider is on the list after `history`.
pub fn admitted(history: &[ObservedAdmission]) -> bool {
    history.last().is_some_and(|event| event.admission.admitted)
}

/// Whether an admission in `history` covers a part of the interval, by the events that Boosts
/// reads: the last ones of the account. Boosts credits only that part.
pub fn covers_part(history: &[ObservedAdmission], from: u64, through: u64) -> bool {
    let ring = &history[history.len().saturating_sub(MAX_EVENTS)..];
    let Some(last) = ring.last() else {
        return false;
    };
    let now = through.max(last.time.into());
    AdmissionHistory::new(last.admission.provider, ring, now)
        .and_then(|history| history.clip(from, through, 0))
        .is_ok_and(|part| part.is_some())
}

/// The records after the vote section: whether the reward parameters were set.
fn read_root_tail(root: &mut Reader<'_>, reward: &RewardConfig) -> Result<bool, DecodeError> {
    fn tag(root: &mut Reader<'_>, name: &[u8; 4]) -> Result<(), DecodeError> {
        (root.bytes(4)? == name)
            .then_some(())
            .ok_or(DecodeError::Invalid)
    }
    tag(root, b"FACT")?;
    root.get::<StreamCode>()?;
    tag(root, b"LOCK")?;
    root.get::<u128>()?;
    tag(root, b"RCFG")?;
    let reward_configured: bool = root.get()?;
    tag(root, b"PCUT")?;
    // The members of each level at the start of each kept epoch.
    let cuts = usize::from(root.get::<u8>()?);
    root.bytes(cuts * (8 + 8 * MAMABOARD_LEVELS))?;
    if !root.is_empty() {
        tag(root, b"RPSE")?;
        let cap: u128 = root.get()?;
        if cap == 0 || !reward_configured || reward.reward_adjustment != 0 {
            return Err(DecodeError::Invalid);
        }
    }
    root.is_empty()
        .then_some(reward_configured)
        .ok_or(DecodeError::Invalid)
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

impl Work {
    pub fn claim_funding(&self) -> u128 {
        let levels = self
            .portions
            .iter()
            .fold(0u128, |mask, row| mask | (1u128 << row.level));
        tee_market_api::root_claim_funding(self.portions.len(), levels.count_ones())
    }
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
    pub membership_routes: u128,
    /// The root has counted all imported NACKL; only then Boosts votes.
    pub import_counted: bool,
}

impl Boosts {
    /// W7, Boosts keep(): warn when one further claim would consume all headroom.
    pub fn working_floor(&self, rent: u128) -> Result<u128, String> {
        use tee_market_api::{BOOSTS_MEMBERSHIP_FUNDING, ROOT_FEE, ROOT_GET_TAP_ROUTE};
        let claims: u128 = self.work.iter().map(Work::claim_funding).sum();
        // Boosts protects both occupied slots before it accepts the next report.
        let report = ROOT_GET_TAP_ROUTE + ROOT_FEE + tee_market_api::root_claim_funding(1, 1);
        rent.checked_add(claims + report + self.membership_routes * BOOSTS_MEMBERSHIP_FUNDING)
            .ok_or_else(|| "Boosts obligations overflow".into())
    }

    pub fn working_balance(&self, shell: u128, rent: u128) -> Result<Option<String>, String> {
        let floor = self.working_floor(rent)?;
        if shell < floor {
            return Err(format!(
                "Fund Boosts before new work: {shell} SHELL base units available, {floor} required"
            ));
        }
        Ok((shell - floor <= tee_market_api::root_claim_funding(1, 1))
            .then(|| format!("Low Boosts balance: {shell} SHELL base units, floor {floor}")))
    }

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
        r.get::<Option<Hash>>()?; // The stable Wallet ID.
        r.get::<Option<u8>>()?; // The level the root counts.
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
        let migration = if r.is_empty() || r.peek(4) == Some(b"ELVL") {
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
        let (mut membership_routes, mut import_counted) = (0, false);
        if r.peek(4) == Some(b"ELVL") {
            r.bytes(4)?;
            // The two levels that the root confirmed last, each with its first epoch.
            for _ in 0..2 {
                r.get::<Option<(u64, u8)>>()?;
            }
            let change = r.get::<Option<((u64, u8), (u128, u128))>>()?;
            let unlocked: u128 = r.get()?;
            let imported: u128 = r.get()?;
            // Boosts::Membership::routes_needed. A pending level change can share the next route.
            membership_routes = u128::from(
                unlocked != 0
                    || imported != 0
                    || change.is_some_and(|((_, next), _)| next != level),
            ) + u128::from(unlocked != 0 && imported != 0);
            import_counted = imported == 0 && change.is_none_or(|(_, (_, sent))| sent == 0);
        }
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
            membership_routes,
            import_counted,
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

#[cfg(test)]
mod tests {
    use super::*;
    use tee_market_api::Encode;

    /// A fresh market: its Root names no other one.
    fn market() -> Shared {
        k1::shared_from_init(&[1; 32], &[1; k1::IDS_LEN]).unwrap()
    }

    fn root_state(listed: u32) -> Vec<u8> {
        let mut root = vec![ROLE_MINING_ROOT | HAS_VOTES | PROVIDER_ACCOUNTS];
        root.extend(vec![1; 32 + k1::IDS_LEN]);
        true.encode(&mut root);
        RewardConfig::genesis(0).encode(&mut root);
        0u64.encode(&mut root);
        1u16.encode(&mut root);
        root.extend(vec![0; TAP_EPOCH_BYTES + MAMABOARD_LEVELS * 8]);
        8u32.encode(&mut root);
        listed.encode(&mut root);
        0u32.encode(&mut root);
        root.extend_from_slice(b"FACT");
        root.extend([0; 136]);
        root.extend_from_slice(b"LOCK");
        0u128.encode(&mut root);
        root.extend_from_slice(b"RCFG\x01PCUT\x00");
        root
    }

    /// The end of the state with `count` open transitions.
    fn transitions(count: u16) -> Vec<u8> {
        let mut end = vec![0x55; usize::from(count) * TRANSITION_BYTES];
        end.extend_from_slice(b"PJ02");
        count.encode(&mut end);
        end.extend([0; 24]);
        end
    }

    #[test]
    fn paused_reward_tail_is_current_and_strict() {
        let raw = root_state(0);
        let state = |parts: &[&[u8]]| [parts.concat(), transitions(0)].concat();
        let cap = 900u128.to_le_bytes();
        let paused = state(&[&raw, b"RPSE", &cap]);
        let root = Root::read(&paused, &market()).unwrap();
        assert!(root.reward_configured);
        assert_eq!(root.reward.reward_adjustment, 0);
        for malformed in [
            state(&[&raw, b"RPSE", &cap[1..]]),
            state(&[&raw, b"RPSE", &cap, b"X"]),
            state(&[&raw, b"RPSE", &[0; 16]]),
        ] {
            assert!(Root::read(&malformed, &market()).is_err());
        }
        let mut malformed = paused.clone();
        let configured = malformed.windows(4).position(|w| w == b"RCFG").unwrap() + 4;
        malformed[configured] = 0;
        assert!(Root::read(&malformed, &market()).is_err());
        let mut malformed = paused;
        malformed[1 + 32 + k1::IDS_LEN + 1 + 16] = 1;
        assert!(Root::read(&malformed, &market()).is_err());
    }

    /// B §5: the root ends with its open provider transitions and holds no list itself.
    #[test]
    fn w7_the_floor_covers_rent_a_future_claim_and_committed_routes() {
        let work = Work {
            epoch: 0,
            code: [0; 32],
            portions: Vec::new(),
        };
        let mut boosts = Boosts {
            balance: 0,
            level: 0,
            locked: 0,
            work: [work.clone(), work],
            generation: 0,
            ballots: Vec::new(),
            pending: Vec::new(),
            migration: None,
            membership_routes: 0,
            import_counted: true,
        };
        let cost = tee_market_api::root_claim_funding(1, 1)
            + tee_market_api::ROOT_GET_TAP_ROUTE
            + tee_market_api::ROOT_FEE;
        assert_eq!(boosts.working_floor(0).unwrap(), cost);
        assert!(boosts.working_balance(cost - 1, 0).is_err());
        assert!(boosts.working_balance(cost, 0).unwrap().is_some());
        assert!(boosts.working_balance(2 * cost + 1, 0).unwrap().is_none());
        boosts.membership_routes = 1;
        let floor = cost + tee_market_api::BOOSTS_MEMBERSHIP_FUNDING + 7;
        assert!(boosts.working_balance(floor - 1, 7).is_err());
        assert!(boosts.working_balance(floor, 7).is_ok());
    }

    /// K1: a Root that kept its account and changed to a fresh market is read as the Root of that
    /// market alone, without and with a pending population.
    #[test]
    fn k1_a_root_that_changed_to_a_fresh_market_is_read_for_that_market() {
        let network: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/activated-root/network.json"
        ))
        .unwrap();
        let bytes = |name: &str| hex::decode(network[name].as_str().unwrap()).unwrap();
        let gosh: Hash = bytes("gosh").try_into().unwrap();
        let market = k1::shared_from_init(&gosh, &bytes("packages")).unwrap();
        let settled = include_bytes!("../tests/fixtures/activated-root/settled.bin");
        let pending = include_bytes!("../tests/fixtures/activated-root/pending.bin");
        for (state, role) in [(&settled[..], 0xdc), (&pending[..], 0xfe)] {
            assert_eq!(state[0], role);
            let root = Root::read(state, &market).unwrap();
            assert!(root.reward_configured);
            assert!(root.current_code().is_some());
            let mut other = market;
            other.root_account[0] ^= 1;
            assert!(Root::read(state, &other).is_err(), "another Root account");
            let mut other = market;
            other.ids.packages.boosts[0] ^= 1;
            assert!(Root::read(state, &other).is_err(), "other packages");
            let fresh = k1::shared(&gosh, &market.ids);
            assert!(Root::read(state, &fresh).is_err(), "a fresh Root");
            assert!(Root::read(&state[..state.len() - 1], &market).is_err());
            // The role and the record come together.
            let mut plain = state.to_vec();
            plain[0] &= !0x10;
            assert!(Root::read(&plain, &market).is_err());
            let anchor = state.windows(4).position(|part| part == b"ANCH").unwrap();
            let mut without = state.to_vec();
            without.drain(anchor..anchor + 433);
            assert!(Root::read(&without, &market).is_err());
        }
    }

    #[test]
    fn b5_pending_population_is_authenticated_by_the_preparation_role() {
        let mut state = [root_state(0), transitions(0)].concat();
        let start = 1 + 32 + k1::IDS_LEN + 1 + RewardConfig::genesis(0).to_bytes().len() + 8 + 2;
        let end = start + TAP_EPOCH_BYTES;
        state[end - 8..end].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(Root::read(&state, &market()).is_err());
        state[0] = PENDING_SNAPSHOT;
        let at = end - 8 * MAMABOARD_VECTOR_SIZE;
        state[at..at + 8].copy_from_slice(&7u64.to_le_bytes());
        assert!(Root::read(&state, &market()).is_ok());
        state[at + 7] = 0x80;
        assert!(Root::read(&state, &market()).is_err());
        state[at + 7] = 0;
        state[at + 8 * MAMABOARD_LEVELS] = 1;
        assert!(Root::read(&state, &market()).is_err());
    }

    #[test]
    fn b5_the_root_with_provider_accounts_is_read_whole() {
        for open in [0, 1, 3] {
            let state = [root_state(0), transitions(open)].concat();
            assert!(
                Root::read(&state, &market()).is_ok(),
                "{open} open transitions"
            );
            assert!(Root::read(&state[..state.len() - 1], &market()).is_err());
            let mut more = state.clone();
            let count = more.len() - TRANSITIONS_FOOTER + 4;
            more[count] += 1;
            assert!(Root::read(&more, &market()).is_err());
        }
        assert!(
            Root::read(&root_state(0), &market()).is_err(),
            "no transitions"
        );
        assert!(Root::read(&[root_state(1), transitions(0)].concat(), &market()).is_err());
        let mut other = [root_state(0), transitions(0)].concat();
        other[0] &= !PROVIDER_ACCOUNTS;
        assert!(Root::read(&other, &market()).is_err());
    }

    /// The state that the mining root itself writes, before and after its reward parameters.
    #[test]
    fn b5_the_root_contract_writes_the_state_that_is_read() {
        use common::avm;
        use common::testing::{self, Call};
        use mining_root::MiningRoot;

        let mut ids = testing::ids();
        ids.packages.boosts = wallet::boosts_code().package_id;
        let shared = k1::shared(&testing::DAPP, &ids);
        let from = avm_contract_sdk::Caller::Internal(avm(k1::multisig(&shared)));
        let to = avm(k1::mining_root(&shared));
        let init = testing::envelope(
            shared.ids.packages.mining_root,
            shared.gosh,
            k1::MINING_ROOT_SALT,
            &k1::root_init(&shared),
        );
        let state = testing::state(&testing::init::<MiningRoot>(Call::new(
            to, from, 0, init, 10,
        )));
        assert!(!Root::read(&state, &shared).unwrap().reward_configured);
        let body = RewardConfig {
            reward_adjustment: 1,
            ..RewardConfig::genesis(10)
        };
        let method = tee_market_api::method::ROOT_SET_PARAMS;
        let set = Call::new(to, from, method, body.to_body(), 10);
        let state = testing::applied(&state, &testing::call::<MiningRoot>(&state, set));
        assert!(Root::read(&state, &shared).unwrap().reward_configured);

        // The state holds the list of accepted codes that the root publishes, and a version
        // accepted later earns too, from its own first epoch.
        let codes = vec![wallet::boosts_code().selected_code_id, [9; 32]];
        let method = tee_market_api::method::ROOT_SET_BOOSTS_CODES;
        let set = Call::new(to, from, method, codes.to_body(), 20);
        let out = testing::call::<MiningRoot>(&state, set);
        let state = testing::applied(&state, &out);
        let root = Root::read(&state, &shared).unwrap();
        let class = tee_market_api::provider_code_approval::EVENT_CLASS;
        let mut events = out.event_intents.iter();
        let event = events.find(|event| event.event_class == class).unwrap();
        let fields = avm_contract_sdk::decode_event_fields(&event.fields_binary).unwrap();
        let [avm_contract_sdk::EventField {
            value: avm_contract_sdk::EventValue::Data(published),
            ..
        }] = fields.as_slice()
        else {
            panic!("{fields:?}")
        };
        assert_eq!(root.codes, Snapshot::from_bytes(published).unwrap());
        let (_, first) = root.current_code().unwrap();
        for code in &codes {
            assert!(root.accepts(code, first));
            assert!(!root.accepts(code, first - REWARD_EPOCH_BLOCKS));
        }
        assert!(!root.accepts(&[8; 32], first));
    }

    const PROVIDER: Hash = [7; 32];

    /// The transitions of the provider at `times`; the first is number `first`.
    fn history(first: u64, times: &[u32]) -> Vec<ObservedAdmission> {
        let event = |(revision, time): (u64, &u32)| ObservedAdmission {
            admission: Admission {
                provider: PROVIDER,
                revision,
                admitted: revision % 2 == 1,
            },
            time: *time,
        };
        (first..).zip(times).map(event).collect()
    }

    #[test]
    fn b2_an_interval_with_a_covered_part_is_eligible() {
        let of = history(1, &[10, 20, 30]);
        for (from, through, covered) in [
            (10, 20, true),
            (30, 40, true),
            (9, 11, true),
            (19, 21, true),
            (20, 31, true),
            (5, 10, false),
            (20, 30, false),
            (10, 10, false),
        ] {
            assert_eq!(covers_part(&of, from, through), covered, "{from}");
        }
        assert!(admitted(&of) && !admitted(&of[..2]) && !admitted(&[]));
        assert!(!covers_part(&[], 10, 20));
    }

    /// Boosts sees only the last events of the account, so an older admission earns nothing there.
    #[test]
    fn b2_an_admission_that_boosts_no_longer_sees_gives_no_credit() {
        let of = history(1, &[10, 20, 30, 40, 50, 60]);
        assert!(!covers_part(&of, 10, 20));
        assert!(covers_part(&of[..5], 10, 20));
        assert!(covers_part(&of, 30, 40));
        assert!(covers_part(&of, 50, 60));
    }

    /// The events of one provider account as a Block Manager gives them; `None` is no answer.
    struct Node(Option<Vec<Event>>);

    #[async_trait::async_trait]
    impl Chain for Node {
        fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
            unreachable!()
        }
        async fn next_events(&self) -> Result<crate::ChainUpdate, String> {
            unreachable!()
        }
        async fn wallet_send(
            &self,
            _: &[u8],
            _: u64,
            _: crate::WalletCall,
        ) -> Result<(), crate::SendError> {
            unreachable!()
        }
        fn market(&self) -> Option<Shared> {
            Some(common::testing::shared())
        }
        async fn account_events(
            &self,
            account: [u8; 64],
            name: &str,
            from: u64,
            nonce: Option<u64>,
        ) -> Result<Vec<Event>, String> {
            let root = k1::mining_root(&common::testing::shared());
            let own = k1::provider_eligibility(&root, &PROVIDER_ELIGIBILITY_PACKAGE, &PROVIDER);
            assert_eq!((account, name), (own.0, "tee.provider.admission"));
            assert_eq!((from, nonce), (0, None));
            self.0.clone().ok_or("no answer".into())
        }
    }

    /// B §5: a request without an answer and a missing event decide nothing; no event at all is a
    /// provider that no vote admitted.
    #[tokio::test]
    async fn b5_a_missing_provider_event_is_not_known() {
        let events: Vec<Event> = history(1, &[10, 20, 30])
            .iter()
            .map(|seen| Event {
                chain_order: String::new(),
                id: Vec::new(),
                source: [0; 64],
                name: EVENT_NAME.into(),
                data: serde_json::json!({FIELD_NAME: hex::encode(seen.admission.to_bytes())}),
                block_time: seen.time.into(),
            })
            .collect();
        let missing = vec![events[0].clone(), events[2].clone()];
        let mut other = events.clone();
        other[1].data = serde_json::json!({FIELD_NAME: "00"});
        for (seen, eligible) in [
            (Some(events), Some(true)),
            (Some(Vec::new()), Some(false)),
            (Some(missing), None),
            (Some(other), None),
            (None, None),
        ] {
            let node = Node(seen);
            assert_eq!(node.idle_boost_eligible(PROVIDER, 10, 20).await, eligible);
        }
    }
}

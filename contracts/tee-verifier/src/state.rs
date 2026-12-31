//! Canonical bounded state and patches against original account-data offsets.

use crate::{
    identity,
    wire::{self, Address, Admission},
    FULL, MALFORMED,
};
use avm_contract_sdk::{MessageOutput, StateOutputMode, StatePatch, StateUpdate};
use std::{borrow::Cow, collections::BTreeMap};
use tee_market_api::k1;

// Pinned AVM account-data limit. Patch output can be much smaller than its result.
const MAX_ACCOUNT_DATA_BYTES: usize = 4_194_304;
// Native max_body_size includes the four-byte ABI JSON length. An admission
// replaces the 80-byte release_id field with the 33-byte maximal retire_at
// field and stores a 32-byte ID plus a four-byte record length.
const MAX_ADMIT_JSON_BYTES: usize = 65_536 - 4;
const MAX_ADMISSION_BYTES: usize = MAX_ADMIT_JSON_BYTES - 80 + 33 + 32 + 4;
// The shortest SNP admission has 149 JSON bytes. A shortest UKI entry takes
// 340 bytes, plus a comma for each entry after the first. Its eight-byte index
// is stored once at most. All accepted measurement numbers are unsigned
// integers, so compact reserialization cannot expand their input spelling.
const MAX_UKI_INDEX_BYTES: usize = if cfg!(feature = "snp") {
    8 * ((MAX_ADMIT_JSON_BYTES - 149 + 1) / 341)
} else {
    0
};
// V7: common header, three admission counts/lengths, and 33 largest records
// including their release and UKI indexes. This reserves bytes, not a count
// limit: a larger actual release region may use otherwise free account data.
const DEFAULT_HEADER_BYTES: usize = 4 + 32 + 4 + 64 + k1::IDS_LEN + 1 + 4 + 4 + 8;
const RELEASE_RESERVE_BYTES: usize =
    DEFAULT_HEADER_BYTES + 3 * 4 + 33 * (MAX_ADMISSION_BYTES + 4 + MAX_UKI_INDEX_BYTES);
const MAX_PATCH_BYTES: usize = 262_144;
const MAX_PATCH_RANGES: usize = 512;

#[derive(Clone)]
pub struct Cache<'a> {
    record: Cow<'a, [u8]>,
}

impl Cache<'_> {
    pub const HEADER_BYTES: usize = tee_market_api::VERIFIER_CACHE_HEADER_BYTES;

    #[cfg(any(feature = "snp", feature = "tdx"))]
    pub fn new(hash: [u8; 32], expires_at: u64, bytes: &[u8]) -> Result<Self, u32> {
        let length = u32::try_from(bytes.len()).map_err(|_| FULL)?;
        let mut record = Vec::with_capacity(Self::HEADER_BYTES + bytes.len());
        record.extend_from_slice(&hash);
        record.extend_from_slice(&expires_at.to_le_bytes());
        record.extend_from_slice(&length.to_le_bytes());
        record.extend_from_slice(bytes);
        Ok(Self {
            record: record.into(),
        })
    }

    pub fn expires_at(&self) -> u64 {
        u64::from_le_bytes(self.record[32..40].try_into().unwrap())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.record[Self::HEADER_BYTES..]
    }
}

pub struct Challenge {
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub code: Option<u32>,
}

const CALLER_BYTES: usize = 64;
const NONCE_END: usize = CALLER_BYTES + 32;
const ISSUED_END: usize = NONCE_END + 8;
const EXPIRES_END: usize = ISSUED_END + 8;
const CHALLENGE_BYTES: usize = EXPIRES_END + 4;
type ChallengeRecord = [u8; CHALLENGE_BYTES];

#[derive(Clone, Copy, Default)]
pub struct Challenges<'a> {
    records: &'a [ChallengeRecord],
    expired: usize,
    change: Option<ChallengeChange>,
}

#[derive(Clone, Copy)]
struct ChallengeChange {
    previous: Option<usize>,
    position: usize,
    record: ChallengeRecord,
}

struct ChallengeEdit<'a> {
    start: usize,
    end: usize,
    bytes: &'a [u8],
}

fn challenge_expiry(record: &ChallengeRecord) -> u64 {
    u64::from_le_bytes(record[ISSUED_END..EXPIRES_END].try_into().unwrap())
}

impl<'a> Challenges<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, u32> {
        let count = reader.count(CHALLENGE_BYTES)? as usize;
        let (records, _) = reader.take(count * CHALLENGE_BYTES)?.as_chunks();
        Ok(Self {
            records,
            ..Self::default()
        })
    }

    fn expired(&self, now: u64) -> usize {
        // The committed verifier state orders records by expiry, then caller.
        self.records
            .partition_point(|record| challenge_expiry(record) <= now)
    }

    pub fn live(&self, caller: Address, now: u64) -> Option<(usize, Challenge)> {
        let first = self.expired(now);
        let caller = caller.bytes();
        let index = first
            + self.records[first..]
                .iter()
                .position(|record| record[..CALLER_BYTES] == caller)?;
        let record = &self.records[index];
        let code = u32::from_le_bytes(record[EXPIRES_END..].try_into().unwrap());
        Some((
            index,
            Challenge {
                nonce: record[CALLER_BYTES..NONCE_END].try_into().unwrap(),
                issued_at: u64::from_le_bytes(record[NONCE_END..ISSUED_END].try_into().unwrap()),
                expires_at: challenge_expiry(record),
                code: (code != u32::MAX).then_some(code),
            },
        ))
    }

    pub fn put(&mut self, caller: Address, previous: Option<usize>, challenge: Challenge) {
        let caller = caller.bytes();
        let position = self.records.partition_point(|record| {
            (challenge_expiry(record), &record[..CALLER_BYTES])
                < (challenge.expires_at, caller.as_slice())
        });
        let mut record = [0; CHALLENGE_BYTES];
        record[..CALLER_BYTES].copy_from_slice(&caller);
        record[CALLER_BYTES..NONCE_END].copy_from_slice(&challenge.nonce);
        record[NONCE_END..ISSUED_END].copy_from_slice(&challenge.issued_at.to_le_bytes());
        record[ISSUED_END..EXPIRES_END].copy_from_slice(&challenge.expires_at.to_le_bytes());
        record[EXPIRES_END..].copy_from_slice(&challenge.code.unwrap_or(u32::MAX).to_le_bytes());
        self.change = Some(ChallengeChange {
            previous,
            position,
            record,
        });
    }

    fn len(&self) -> usize {
        self.records.len() - self.expired
            + usize::from(self.change.is_some_and(|change| change.previous.is_none()))
    }

    fn edits(&self) -> impl Iterator<Item = ChallengeEdit<'_>> {
        let expired = (self.expired != 0).then_some(ChallengeEdit {
            start: 0,
            end: self.expired,
            bytes: &[],
        });
        let Some(change) = &self.change else {
            return [expired, None, None].into_iter().flatten();
        };
        let replace = change.previous == Some(change.position);
        let insert = Some(ChallengeEdit {
            start: change.position,
            end: change.position + usize::from(replace),
            bytes: &change.record,
        });
        let remove = change
            .previous
            .filter(|_| !replace)
            .map(|previous| ChallengeEdit {
                start: previous,
                end: previous + 1,
                bytes: &[],
            });
        if change
            .previous
            .is_some_and(|previous| previous < change.position)
        {
            [expired, remove, insert].into_iter().flatten()
        } else {
            [expired, insert, remove].into_iter().flatten()
        }
    }
}

#[derive(Default)]
pub struct Admissions<'a> {
    records: &'a [u8],
    count: u32,
    directory: &'a [u8],
    uki_directory: &'a [u8],
    change: Option<([u8; 32], Vec<u8>)>,
}

fn release_record<'a>(reader: &mut Reader<'a>) -> Result<([u8; 32], &'a [u8]), u32> {
    let id = reader.array()?;
    let len = reader.u32()? as usize;
    Ok((id, reader.take(len)?))
}

impl<'a> Admissions<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Self, u32> {
        let count = reader.count(36)?;
        let records_len = reader.u32()? as usize;
        let directory = reader.take(count as usize * 4)?;
        let uki_count = reader.count(8)? as usize;
        let uki_directory = reader.take(uki_count * 8)?;
        Ok(Self {
            records: reader.take(records_len)?,
            count,
            directory,
            uki_directory,
            change: None,
        })
    }

    pub fn get(&self, id: &[u8; 32]) -> Result<Option<Admission>, u32> {
        let index = lower_bound(self.directory.len() / 4, |i| {
            let offset = index_word(self.directory, i * 4)?;
            Ok(self.record(offset)?.0 < *id)
        })?;
        if index < self.directory.len() / 4 {
            let (stored, record) = self.record(index_word(self.directory, index * 4)?)?;
            if stored == *id {
                return decode_admission(record).map(Some);
            }
        }
        Ok(None)
    }

    fn record(&self, offset: usize) -> Result<([u8; 32], &'a [u8]), u32> {
        release_record(&mut Reader(self.records.get(offset..).ok_or(MALFORMED)?))
    }

    #[cfg(feature = "snp")]
    pub fn uki(
        &self,
        measurement: &[u8; 48],
        now: u64,
    ) -> Result<Option<tee_miner_verifier::SnpUkiEntry>, u32> {
        let wanted = hex::encode(measurement);
        let wanted = wanted.as_bytes();
        let index = lower_bound(self.uki_directory.len() / 8, |i| {
            let (candidate, record) = self.uki_index_entry(i)?;
            Ok(candidate < wanted || (candidate == wanted && retirement(record)? <= now))
        })?;
        if index == self.uki_directory.len() / 8 {
            return Ok(None);
        }
        let (candidate, record) = self.uki_index_entry(index)?;
        if candidate == wanted {
            matching_uki(record, wanted)
        } else {
            Ok(None)
        }
    }

    #[cfg(feature = "snp")]
    fn uki_index_entry(&self, index: usize) -> Result<(&'a [u8], &'a [u8]), u32> {
        let (_, record) = self.record(index_word(self.uki_directory, index * 8)?)?;
        let offset = index_word(self.uki_directory, index * 8 + 4)?;
        Ok((record.get(offset..offset + 96).ok_or(MALFORMED)?, record))
    }

    pub fn put(&mut self, id: [u8; 32], entry: &Admission) -> Result<(), u32> {
        let bytes = serde_json::to_vec(entry).map_err(|_| MALFORMED)?;
        let mut record = id.to_vec();
        record.extend_from_slice(&u32::try_from(bytes.len()).map_err(|_| FULL)?.to_le_bytes());
        record.extend(bytes);
        self.change = Some((id, record));
        Ok(())
    }

    fn chunks(&self, chunks: &mut Vec<Chunk<'a>>) -> Result<(), u32> {
        let Some((replacement, encoded)) = &self.change else {
            count(chunks, 1, self.count as usize)?;
            chunks.extend([
                Chunk {
                    key: vec![1, 1],
                    bytes: (self.records.len() as u32).to_le_bytes().to_vec().into(),
                },
                Chunk {
                    key: vec![1, 2],
                    bytes: self.directory.into(),
                },
                Chunk {
                    key: vec![1, 3],
                    bytes: ((self.uki_directory.len() / 8) as u32)
                        .to_le_bytes()
                        .to_vec()
                        .into(),
                },
                Chunk {
                    key: vec![1, 4],
                    bytes: self.uki_directory.into(),
                },
            ]);
            chunks.push(Chunk {
                key: vec![1, 5],
                bytes: self.records.into(),
            });
            return Ok(());
        };
        let mut reader = Reader(self.records);
        let mut start = self.records.len();
        let mut end = start;
        let mut total = self.count as usize + 1;
        while !reader.0.is_empty() {
            let offset = self.records.len() - reader.0.len();
            let (id, _) = release_record(&mut reader)?;
            if id >= *replacement {
                start = offset;
                end = offset;
                if id == *replacement {
                    total -= 1;
                    end = self.records.len() - reader.0.len();
                }
                break;
            }
        }
        let prefix = &self.records[..start];
        let suffix = &self.records[end..];
        count(chunks, 1, total)?;
        let (directory, uki_directory) = build_directories([prefix, encoded, suffix], total)?;
        let len = prefix.len() + encoded.len() + suffix.len();
        chunks.extend([
            Chunk {
                key: vec![1, 1],
                bytes: (len as u32).to_le_bytes().to_vec().into(),
            },
            Chunk {
                key: vec![1, 2],
                bytes: directory.into(),
            },
            Chunk {
                key: vec![1, 3],
                bytes: ((uki_directory.len() / 8) as u32)
                    .to_le_bytes()
                    .to_vec()
                    .into(),
            },
            Chunk {
                key: vec![1, 4],
                bytes: uki_directory.into(),
            },
            Chunk {
                key: vec![1, 5],
                bytes: prefix.into(),
            },
            Chunk {
                key: vec![1, 6],
                bytes: encoded.clone().into(),
            },
            Chunk {
                key: vec![1, 7],
                bytes: suffix.into(),
            },
        ]);
        Ok(())
    }
}

fn index_word(bytes: &[u8], at: usize) -> Result<usize, u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(MALFORMED)?
            .try_into()
            .map_err(|_| MALFORMED)?,
    ) as usize)
}

fn lower_bound(count: usize, less: impl Fn(usize) -> Result<bool, u32>) -> Result<usize, u32> {
    let (mut lo, mut hi) = (0, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if less(mid)? {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

#[cfg(feature = "snp")]
#[derive(serde::Deserialize)]
struct UkiAdmission<'a> {
    #[serde(borrow)]
    measurements: UkiMeasurements<'a>,
}

#[cfg(feature = "snp")]
#[derive(serde::Deserialize)]
struct UkiMeasurements<'a> {
    #[serde(borrow)]
    uki: Vec<&'a serde_json::value::RawValue>,
}

#[cfg(feature = "snp")]
fn measurements(
    record: &[u8],
) -> Result<impl Iterator<Item = Result<(&[u8], &serde_json::value::RawValue), u32>>, u32> {
    #[derive(serde::Deserialize)]
    struct Measurement<'a> {
        measurement: &'a str,
    }
    let admission: UkiAdmission<'_> = serde_json::from_slice(record).map_err(|_| MALFORMED)?;
    Ok(admission.measurements.uki.into_iter().map(|entry| {
        let value: Measurement<'_> = serde_json::from_str(entry.get()).map_err(|_| MALFORMED)?;
        Ok((value.measurement.as_bytes(), entry))
    }))
}

#[cfg(feature = "snp")]
fn matching_uki(
    record: &[u8],
    wanted: &[u8],
) -> Result<Option<tee_miner_verifier::SnpUkiEntry>, u32> {
    for value in measurements(record)? {
        let (measurement, entry) = value?;
        if measurement == wanted {
            return serde_json::from_str(entry.get())
                .map(Some)
                .map_err(|_| MALFORMED);
        }
    }
    Ok(None)
}

#[cfg(feature = "snp")]
fn retirement(record: &[u8]) -> Result<u64, u32> {
    // Admission serialization places the unsigned retirement time last.
    let value = record.strip_suffix(b"}").ok_or(MALFORMED)?;
    let digits = value
        .iter()
        .rev()
        .take(21)
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    std::str::from_utf8(&value[value.len() - digits..])
        .map_err(|_| MALFORMED)?
        .parse()
        .map_err(|_| MALFORMED)
}

fn build_directories(parts: [&[u8]; 3], count: usize) -> Result<(Vec<u8>, Vec<u8>), u32> {
    let mut directory = Vec::with_capacity(count * 4);
    let mut start = 0u32;
    #[cfg(feature = "snp")]
    let mut uki = Vec::new();
    for part in parts {
        let mut reader = Reader(part);
        while !reader.0.is_empty() {
            let offset = start + (part.len() - reader.0.len()) as u32;
            let (_, _record) = release_record(&mut reader)?;
            directory.extend_from_slice(&offset.to_le_bytes());
            #[cfg(feature = "snp")]
            for entry in measurements(_record)? {
                let (measurement, _) = entry?;
                let at = (measurement.as_ptr() as usize)
                    .checked_sub(_record.as_ptr() as usize)
                    .ok_or(MALFORMED)?;
                uki.push((measurement, offset, at as u32, retirement(_record)?));
            }
        }
        start += part.len() as u32;
    }
    #[cfg(feature = "snp")]
    let matches = {
        uki.sort_unstable_by_key(|&(measurement, offset, at, _)| (measurement, offset, at));
        let mut matches = Vec::new();
        let mut previous = &[][..];
        let mut retire_at = 0;
        for (measurement, offset, at, until) in uki {
            if measurement != previous {
                previous = measurement;
                retire_at = 0;
            }
            // In release order keep only entries that can be the first live one.
            if until > retire_at {
                matches.extend_from_slice(&offset.to_le_bytes());
                matches.extend_from_slice(&at.to_le_bytes());
                retire_at = until;
            }
        }
        matches
    };
    #[cfg(not(feature = "snp"))]
    let matches = Vec::new();
    Ok((directory, matches))
}

fn decode_admission(bytes: &[u8]) -> Result<Admission, u32> {
    serde_json::from_slice(bytes).map_err(|_| MALFORMED)
}

pub struct State<'a> {
    pub owner: Address,
    pub packages: &'a [u8],
    /// K4: the code takes no upgrade.
    pub code_locked: bool,
    pub counter: u64,
    #[cfg(feature = "nitro")]
    pub notification_sequence: u64,
    #[cfg(feature = "nitro")]
    pub module_receipts: crate::module_receipt::Receipts<'a>,
    pub challenge_s: u32,
    pub registration_s: u32,
    pub admitted: Admissions<'a>,
    pub cache: BTreeMap<[u8; 32], Cache<'a>>,
    pub challenges: Challenges<'a>,
}

impl<'a> State<'a> {
    pub fn new(owner: Address, packages: &'a [u8]) -> Self {
        Self {
            owner,
            packages,
            code_locked: false,
            counter: 0,
            #[cfg(feature = "nitro")]
            notification_sequence: 0,
            #[cfg(feature = "nitro")]
            module_receipts: crate::module_receipt::Receipts::default(),
            challenge_s: 600,
            registration_s: 86_400,
            admitted: Admissions {
                directory: &[],
                ..Admissions::default()
            },
            cache: BTreeMap::new(),
            challenges: Challenges::default(),
        }
    }

    #[cfg(feature = "nitro")]
    pub fn next_notification(&mut self, method: u64) -> Result<u64, u32> {
        let next = self.notification_sequence.checked_add(1).ok_or(FULL)?;
        let handler = common::daughter_ticket::handler(next, method).ok_or(FULL)?;
        self.notification_sequence = next;
        Ok(handler)
    }

    /// Only the fixed header is needed to validate a native callback. Do not
    /// load or rewrite the large admission/challenge/cache regions.
    #[cfg(feature = "nitro")]
    pub fn notification_context(bytes: &[u8]) -> Result<(Address, u64), u32> {
        let mut reader = Reader(wire::bytes(bytes)?);
        let owner_key = reader.array::<32>()?;
        let version = reader.take(4)?;
        let owner = Address::from_bytes(reader.array()?);
        if owner.account_id != owner_key
            || !matches!(
                version,
                b"TVS3" | b"TVS4" | b"TVS5" | b"TVS6" | b"TVS7" | b"TVS8"
            )
        {
            return Err(MALFORMED);
        }
        let anchored = matches!(version, b"TVS5" | b"TVS6" | b"TVS8");
        let packages = reader.take(if anchored {
            k1::CONFIGURED_INIT_LEN
        } else {
            k1::IDS_LEN
        })?;
        if !identity::valid_init(packages) {
            return Err(MALFORMED);
        }
        reader.take(1 + 4 + 4 + 8)?;
        let has_sequence = matches!(version, b"TVS4" | b"TVS6" | b"TVS7" | b"TVS8");
        let sequence = if has_sequence { reader.u64()? } else { 0 };
        if sequence > common::daughter_ticket::MAX_SEQUENCE || (has_sequence && sequence == 0) {
            return Err(MALFORMED);
        }
        Ok((identity::code_store(packages, owner.dapp_id), sequence))
    }

    /// K1: the contract with the deployer and miner code.
    pub fn code_store(&self) -> Address {
        identity::code_store(self.packages, self.owner.dapp_id)
    }

    /// K1: the order contract of a module operator.
    #[cfg(feature = "nitro")]
    pub fn order(&self, operator: [u8; 32]) -> Address {
        identity::order(self.packages, self.owner.dapp_id, operator)
    }

    /// K1: the wallet of `key`.
    pub fn wallet(&self, key: [u8; 32]) -> Address {
        identity::wallet(self.packages, self.owner.dapp_id, key)
    }

    pub fn cleanup(&mut self, now: u64) {
        self.cache.retain(|_, record| record.expires_at() > now);
        self.challenges.expired = self.challenges.expired(now);
    }

    pub fn decode(bytes: &'a [u8]) -> Result<Self, u32> {
        if bytes.len() > MAX_ACCOUNT_DATA_BYTES {
            return Err(MALFORMED);
        }
        let mut reader = Reader(wire::bytes(bytes)?);
        let owner_key = reader.array::<32>()?;
        let version = reader.take(4)?;
        let has_sequence =
            matches!(version, b"TVS4" | b"TVS6" | b"TVS7" | b"TVS8") && cfg!(feature = "nitro");
        if !matches!(version, b"TVS3" | b"TVS5") && !has_sequence {
            return Err(MALFORMED);
        }
        let owner = Address::from_bytes(reader.array()?);
        if owner.account_id != owner_key {
            return Err(MALFORMED);
        }
        let anchored = matches!(version, b"TVS5" | b"TVS6" | b"TVS8");
        let packages = reader.take(if anchored {
            k1::CONFIGURED_INIT_LEN
        } else {
            k1::IDS_LEN
        })?;
        if !identity::valid_init(packages) {
            return Err(MALFORMED);
        }
        let code_locked = match reader.array()? {
            [0] => false,
            [1] => true,
            _ => return Err(MALFORMED),
        };
        let challenge_s = reader.u32()?;
        let registration_s = reader.u32()?;
        if challenge_s == 0 || registration_s == 0 {
            return Err(MALFORMED);
        }
        let counter = reader.u64()?;
        let mut state = Self::new(owner, packages);
        state.code_locked = code_locked;
        state.challenge_s = challenge_s;
        state.registration_s = registration_s;
        state.counter = counter;
        #[cfg(feature = "nitro")]
        if has_sequence {
            state.notification_sequence = reader.u64()?;
            if state.notification_sequence == 0
                || state.notification_sequence > common::daughter_ticket::MAX_SEQUENCE
            {
                return Err(MALFORMED);
            }
        }
        #[cfg(feature = "nitro")]
        if matches!(version, b"TVS7" | b"TVS8") {
            use crate::module_receipt::{Receipt, Receipts};
            let count = reader.count(Receipt::BYTES)? as usize;
            state.module_receipts = Receipts::from_records(
                reader.take(count.checked_mul(Receipt::BYTES).ok_or(MALFORMED)?)?,
            )?;
        }
        state.admitted = Admissions::read(&mut reader)?;
        for _ in 0..reader.count(Cache::HEADER_BYTES)? {
            let start = reader.0;
            let hash = reader.array()?;
            reader.u64()?;
            let length = reader.u32()? as usize;
            reader.take(length)?;
            let record = Cache {
                record: start[..Cache::HEADER_BYTES + length].into(),
            };
            if state.cache.insert(hash, record).is_some() {
                return Err(MALFORMED);
            }
        }
        state.challenges = Challenges::read(&mut reader)?;
        if !reader.0.is_empty() {
            return Err(MALFORMED);
        }
        Ok(state)
    }

    /// Challenge edits refer to the packed input section and leave surviving
    /// records in place. The other sections use independent stable chunk keys.
    pub fn chunks(&self) -> Result<Chunks<'a>, u32> {
        let mut chunks = Vec::new();
        let mut header = vec![0; 4]; // The canonical ABI bytes length, filled below.
        header.extend_from_slice(&self.owner.account_id); // SDK owner_key_offset = 4.
        #[cfg(feature = "nitro")]
        let has_sequence = self.notification_sequence != 0;
        #[cfg(not(feature = "nitro"))]
        let has_sequence = false;
        #[cfg(feature = "nitro")]
        let has_receipts = !self.module_receipts.is_empty();
        #[cfg(not(feature = "nitro"))]
        let has_receipts = false;
        if has_receipts && !has_sequence {
            return Err(MALFORMED);
        }
        header.extend_from_slice(
            match (
                self.packages.len() == k1::CONFIGURED_INIT_LEN,
                has_sequence,
                has_receipts,
            ) {
                (false, false, _) => b"TVS3",
                (false, true, false) => b"TVS4",
                (true, false, _) => b"TVS5",
                (true, true, false) => b"TVS6",
                (false, true, true) => b"TVS7",
                (true, true, true) => b"TVS8",
            },
        );
        header.extend_from_slice(&self.owner.bytes());
        header.extend_from_slice(self.packages);
        header.push(u8::from(self.code_locked));
        header.extend_from_slice(&self.challenge_s.to_le_bytes());
        header.extend_from_slice(&self.registration_s.to_le_bytes());
        header.extend_from_slice(&self.counter.to_le_bytes());
        #[cfg(feature = "nitro")]
        if has_sequence {
            header.extend_from_slice(&self.notification_sequence.to_le_bytes());
        }
        chunks.push(Chunk {
            key: vec![0],
            bytes: header.into(),
        });
        #[cfg(feature = "nitro")]
        if has_receipts {
            count(&mut chunks, 0, self.module_receipts.len())?;
            let records = self.module_receipts.records();
            if let Some((at, receipt)) = self.module_receipts.insertion() {
                if records.is_empty() {
                    chunks.push(Chunk {
                        key: vec![0, 1],
                        bytes: receipt.bytes().into(),
                    });
                } else {
                    chunks.extend([
                        Chunk {
                            key: vec![0, 1],
                            bytes: records[..at].into(),
                        },
                        Chunk {
                            key: vec![0, 2],
                            bytes: receipt.bytes().into(),
                        },
                        Chunk {
                            key: vec![0, 3],
                            bytes: records[at..].into(),
                        },
                    ]);
                }
            } else {
                chunks.push(Chunk {
                    key: vec![0, 1],
                    bytes: records.into(),
                });
            }
        }
        self.admitted.chunks(&mut chunks)?;
        count(&mut chunks, 2, self.cache.len())?;
        let mut cache: Vec<_> = self.cache.iter().collect();
        cache.sort_by_key(|(key, record)| (record.expires_at(), **key));
        for (hash, cache) in cache {
            chunks.push(Chunk {
                key: key(2, Some(cache.expires_at()), hash),
                bytes: cache.record.clone(),
            });
        }
        count(&mut chunks, 3, self.challenges.len())?;
        let length = chunks.iter().map(|chunk| chunk.bytes.len()).sum::<usize>()
            + self.challenges.len() * CHALLENGE_BYTES;
        if length > MAX_ACCOUNT_DATA_BYTES {
            return Err(FULL);
        }
        let body_length = u32::try_from(length - 4).map_err(|_| FULL)?;
        chunks[0].bytes.to_mut()[..4].copy_from_slice(&body_length.to_le_bytes());
        Ok(Chunks(chunks, self.challenges))
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], u32> {
        let value = self.0.get(..length).ok_or(MALFORMED)?;
        self.0 = &self.0[length..];
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], u32> {
        self.take(N)?.try_into().map_err(|_| MALFORMED)
    }
    fn u32(&mut self) -> Result<u32, u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, u32> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn count(&mut self, minimum_record_bytes: usize) -> Result<u32, u32> {
        let count = self.u32()?;
        if count as usize > self.0.len() / minimum_record_bytes {
            return Err(MALFORMED);
        }
        Ok(count)
    }
}

#[derive(Clone)]
struct Chunk<'a> {
    key: Vec<u8>,
    bytes: Cow<'a, [u8]>,
}

pub struct Chunks<'a>(Vec<Chunk<'a>>, Challenges<'a>);

impl Chunks<'_> {
    pub fn bytes(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(
            self.0.iter().map(|chunk| chunk.bytes.len()).sum::<usize>()
                + self.1.len() * CHALLENGE_BYTES,
        );
        for chunk in &self.0 {
            result.extend_from_slice(&chunk.bytes);
        }
        let mut end = 0;
        for edit in self.1.edits() {
            result.extend_from_slice(self.1.records[end..edit.start].as_flattened());
            result.extend_from_slice(edit.bytes);
            end = edit.end;
        }
        result.extend_from_slice(self.1.records[end..].as_flattened());
        result
    }

    pub fn matches(&self, mut encoded: &[u8]) -> bool {
        for chunk in &self.0 {
            let Some((head, remainder)) = encoded.split_at_checked(chunk.bytes.len()) else {
                return false;
            };
            if !std::ptr::eq(head, chunk.bytes.as_ref()) && head != chunk.bytes.as_ref() {
                return false;
            }
            encoded = remainder;
        }
        // The unchanged challenge records are exactly this input slice.
        std::ptr::eq(encoded, self.1.records.as_flattened())
            || (encoded.is_empty() && self.1.records.is_empty())
    }

    pub fn check_cache_room(&self) -> Result<(), u32> {
        if self.size_of_sections(|section| section == 2) > self.partition_bytes() {
            return Err(FULL);
        }
        Ok(())
    }

    pub fn check_challenge_room(&self) -> Result<(), u32> {
        if self.size_of_sections(|section| section == 3) + self.1.len() * CHALLENGE_BYTES
            > self.partition_bytes()
        {
            return Err(FULL);
        }
        Ok(())
    }

    fn partition_bytes(&self) -> usize {
        // Public callers cannot consume the release store's 33 reserved
        // admissions. Above that reserve, use the actual serialized region.
        // Each public partition pays its own count. When the remaining byte
        // count is odd, the single rounding byte stays unallocated.
        let releases = self.size_of_sections(|section| section <= 1);
        let extra_header = self.0[0].bytes.len().saturating_sub(DEFAULT_HEADER_BYTES);
        let pending_sequence = if cfg!(feature = "nitro") && extra_header == 0 {
            8
        } else {
            0
        };
        let receipts = self
            .0
            .iter()
            .filter(|chunk| chunk.key[0] == 0 && chunk.key.len() > 1)
            .map(|chunk| chunk.bytes.len())
            .sum::<usize>();
        MAX_ACCOUNT_DATA_BYTES.saturating_sub(
            (releases + pending_sequence)
                .max(RELEASE_RESERVE_BYTES + extra_header + pending_sequence + receipts),
        ) / 2
    }

    fn size_of_sections(&self, include: impl Fn(u8) -> bool) -> usize {
        self.0
            .iter()
            .filter(|chunk| include(chunk.key[0]))
            .map(|chunk| chunk.bytes.len())
            .sum()
    }

    pub fn output(
        &self,
        old: Option<&Chunks<'_>>,
        mode: StateOutputMode,
    ) -> Result<MessageOutput, u32> {
        let update = match mode {
            StateOutputMode::FullReplace => StateUpdate::FullReplace(self.bytes()),
            StateOutputMode::DataPatchList => {
                let empty = Chunks(Vec::new(), Challenges::default());
                StateUpdate::DataPatchList(patches(old.unwrap_or(&empty), self)?)
            }
        };
        Ok(MessageOutput::success(update))
    }
}

fn count(chunks: &mut Vec<Chunk<'_>>, section: u8, length: usize) -> Result<(), u32> {
    chunks.push(Chunk {
        key: vec![section, 0],
        bytes: u32::try_from(length)
            .map_err(|_| FULL)?
            .to_le_bytes()
            .to_vec()
            .into(),
    });
    Ok(())
}

fn key(section: u8, expires: Option<u64>, id: &[u8]) -> Vec<u8> {
    let mut key = vec![section, 1];
    if let Some(expires) = expires {
        key.extend_from_slice(&expires.to_be_bytes());
    }
    key.extend_from_slice(id);
    key
}

/// Merge the ordered record streams. Patch offsets always refer to the OLD
/// state: insertions and deletions do not copy or rewrite a surviving suffix.
/// Each call changes at most one record per section plus expired cache entries and challenges.
fn patches(old: &Chunks<'_>, new: &Chunks<'_>) -> Result<Vec<StatePatch>, u32> {
    use std::cmp::Ordering;
    // Split only the borrowed receipt slice at the one new insertion.
    // The surrounding bytes remain identical and are never copied.
    let receipt_split;
    let old = if let Some(mid) = new.0.iter().position(|chunk| chunk.key == [0, 2]) {
        let index = old
            .0
            .iter()
            .position(|chunk| chunk.key == [0, 1])
            .ok_or(MALFORMED)?;
        let records = old.0[index].bytes.as_ref();
        let at = new.0[mid - 1].bytes.len();
        let (prefix, suffix) = records.split_at_checked(at).ok_or(MALFORMED)?;
        let mut chunks = old.0[..index].to_vec();
        chunks.extend([
            Chunk {
                key: vec![0, 1],
                bytes: prefix.into(),
            },
            Chunk {
                key: vec![0, 3],
                bytes: suffix.into(),
            },
        ]);
        chunks.extend_from_slice(&old.0[index + 1..]);
        receipt_split = Chunks(chunks, old.1);
        &receipt_split
    } else {
        old
    };
    let split;
    let old = if let Some(mid) = new.0.iter().position(|chunk| chunk.key == [1, 6]) {
        let index = old
            .0
            .iter()
            .position(|chunk| chunk.key == [1, 5])
            .ok_or(MALFORMED)?;
        let releases = old.0[index].bytes.as_ref();
        let start = new.0[mid - 1].bytes.len();
        let end = releases
            .len()
            .checked_sub(new.0[mid + 1].bytes.len())
            .ok_or(MALFORMED)?;
        let mut chunks = old.0[..index].to_vec();
        for (index, bytes) in [
            releases.get(..start),
            releases.get(start..end),
            releases.get(end..),
        ]
        .into_iter()
        .enumerate()
        {
            chunks.push(Chunk {
                key: vec![1, index as u8 + 5],
                bytes: bytes.ok_or(MALFORMED)?.into(),
            });
        }
        chunks.extend_from_slice(&old.0[index + 1..]);
        split = Chunks(chunks, old.1);
        &split
    } else {
        old
    };
    let mut patches = Vec::new();
    let (mut i, mut j, mut offset) = (0usize, 0usize, 0usize);
    let mut pending: Option<StatePatch> = None;
    while i < old.0.len() || j < new.0.len() {
        let order = match (old.0.get(i), new.0.get(j)) {
            (Some(a), Some(b)) => a.key.cmp(&b.key),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        if order == Ordering::Equal
            && (std::ptr::eq(old.0[i].bytes.as_ref(), new.0[j].bytes.as_ref())
                || old.0[i].bytes == new.0[j].bytes)
        {
            if let Some(patch) = pending.take() {
                patches.push(patch);
            }
            offset += old.0[i].bytes.len();
            i += 1;
            j += 1;
            continue;
        }
        let patch = pending.get_or_insert_with(|| StatePatch {
            offset: offset as u32,
            old_len: 0,
            new_bytes: Vec::new(),
        });
        if order != Ordering::Greater {
            let length = old.0[i].bytes.len();
            patch.old_len += length as u32;
            offset += length;
            i += 1;
        }
        if order != Ordering::Less {
            patch.new_bytes.extend_from_slice(&new.0[j].bytes);
            j += 1;
        }
    }
    for edit in new.1.edits() {
        let start = (offset + edit.start * CHALLENGE_BYTES) as u32;
        if pending
            .as_ref()
            .is_some_and(|patch| patch.offset + patch.old_len != start)
        {
            patches.push(pending.take().unwrap());
        }
        let patch = pending.get_or_insert_with(|| StatePatch {
            offset: start,
            old_len: 0,
            new_bytes: Vec::new(),
        });
        patch.old_len += ((edit.end - edit.start) * CHALLENGE_BYTES) as u32;
        patch.new_bytes.extend_from_slice(edit.bytes);
    }
    if let Some(patch) = pending {
        patches.push(patch);
    }
    if patches.len() > MAX_PATCH_RANGES
        || patches
            .iter()
            .map(|patch| patch.new_bytes.len())
            .sum::<usize>()
            > MAX_PATCH_BYTES
    {
        return Err(FULL);
    }
    Ok(patches)
}

#[cfg(test)]
mod root_anchor_tests {
    use super::*;

    #[test]
    fn retained_root_constructor_is_persisted_in_verifier_header() {
        let owner = Address {
            dapp_id: [0x55; 32],
            account_id: [0x55; 32],
        };
        let ids = [0x31; k1::IDS_LEN];
        let legacy = State::new(owner, &ids).chunks().unwrap().bytes();
        assert_eq!(&legacy[36..40], b"TVS3");
        let mut init = ids.to_vec();
        init.extend_from_slice(b"ROOT");
        init.extend_from_slice(&[0x73; 32]);
        let state = State::new(owner, &init);
        let encoded = state.chunks().unwrap().bytes();
        assert_eq!(&encoded[36..40], b"TVS5");
        assert_eq!(encoded.len(), legacy.len() + 36);
        let decoded = State::decode(&encoded).unwrap();
        assert_eq!(decoded.packages, init.as_slice());
        assert_eq!(decoded.code_store(), state.code_store());
        assert_eq!(decoded.chunks().unwrap().bytes(), encoded);
        #[cfg(feature = "nitro")]
        {
            let mut state = decoded;
            state.notification_sequence = 1;
            let with_sequence = state.chunks().unwrap().bytes();
            assert_eq!(&with_sequence[36..40], b"TVS6");
            assert_eq!(
                State::notification_context(&with_sequence).unwrap(),
                (state.code_store(), 1)
            );
        }
    }
}

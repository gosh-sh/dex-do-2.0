//! Fresh version 5 book storage. Contracts read the fixed header and indexed records
//! lazily; `BookState` remains the complete, convenient off-chain snapshot.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec::Fixed;
use crate::{
    BookBoosts, BookInit, BookState, Decode, DecodeError, Encode, FailedDeploy, FailedDeploys,
    MarketValues, Reader, StoredOffer,
};

pub const MAGIC: [u8; 4] = *b"BK10";
/// Same control/offer/retained records; hourly payload omits the duplicate snapshot.
pub const LAZY_MAGIC: [u8; 4] = *b"BK11";
pub const COVERAGE_MAGIC: [u8; 4] = *b"BK12";
pub const INDEXED_MAGIC: [u8; 4] = *b"BK13";
pub const REFERRAL_PAIR_LEN: usize = 144;
pub const REFERRAL_EXPIRY_LEN: usize = 40;
pub const REFERRAL_ITEM_LEN: usize = REFERRAL_PAIR_LEN + REFERRAL_EXPIRY_LEN;
pub const REFERRAL_FOOTER_LEN: usize = 4;
pub fn indexed_magic(m: &[u8]) -> bool {
    m == COVERAGE_MAGIC || m == INDEXED_MAGIC
}

/// One immutable referral pair. The two sorted native indexes share the
/// same key, so bounded expiry cleanup can never leave one half behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferralPair {
    pub key: [u8; 32],
    pub binding: [u8; 32],
    pub lease: [u8; 32],
    pub beneficiary: [u8; 32],
    pub ends_at: u64,
    pub consumed: bool,
}
impl ReferralPair {
    pub fn read(raw: &[u8]) -> Result<Self, DecodeError> {
        if raw.len() != REFERRAL_PAIR_LEN || raw[137..].iter().any(|b| *b != 0) {
            return Err(DecodeError::Invalid);
        }
        let mut r = Reader::new(raw);
        Ok(Self {
            key: r.get()?,
            binding: r.get()?,
            lease: r.get()?,
            beneficiary: r.get()?,
            ends_at: r.get()?,
            consumed: r.get()?,
        })
    }
    pub fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.key.encode(out);
        self.binding.encode(out);
        self.lease.encode(out);
        self.beneficiary.encode(out);
        self.ends_at.encode(out);
        self.consumed.encode(out);
        out.resize(start + REFERRAL_PAIR_LEN, 0);
    }
    pub fn expiry(&self) -> [u8; REFERRAL_EXPIRY_LEN] {
        let mut raw = [0; REFERRAL_EXPIRY_LEN];
        raw[..8].copy_from_slice(&self.ends_at.to_be_bytes());
        raw[8..].copy_from_slice(&self.key);
        raw
    }
    pub fn records(&self) -> [RetainedBookRecord; 2] {
        [
            RetainedBookRecord::ReferralPurchase {
                binding: self.binding,
                lease: self.lease,
                ends_at: self.ends_at,
                consumed: self.consumed,
            },
            RetainedBookRecord::ReferralAuthorization {
                key: self.key,
                beneficiary: self.beneficiary,
                ends_at: self.ends_at,
            },
        ]
    }
}
/// BK13 tail: key-sorted 144-byte pairs, expiry-sorted 40-byte entries,
/// then u32 count. Header offsets and active coverage/deploy wire unchanged.
pub fn referral_tail(raw: &[u8]) -> Result<(usize, usize, usize), DecodeError> {
    let footer = raw
        .len()
        .checked_sub(REFERRAL_FOOTER_LEN)
        .ok_or(DecodeError::Truncated)?;
    let count = u32::read(&raw[footer..]) as usize;
    let start = footer
        .checked_sub(
            count
                .checked_mul(REFERRAL_ITEM_LEN)
                .ok_or(DecodeError::Invalid)?,
        )
        .ok_or(DecodeError::Invalid)?;
    Ok((start, start + count * REFERRAL_PAIR_LEN, count))
}
/// Low 64 bits in little-endian order of the domain-separated BLAKE3 hash
/// of the book model hash and the little-endian flags.
pub fn market_event_class(model_hash: &[u8; 32], flags: u64) -> u64 {
    const DOMAIN: &[u8] = b"TEE_MARKET_BOOK_VALUES";
    let mut key = [0; DOMAIN.len() + 32 + 8];
    key[..DOMAIN.len()].copy_from_slice(DOMAIN);
    key[DOMAIN.len()..DOMAIN.len() + 32].copy_from_slice(model_hash);
    key[DOMAIN.len() + 32..].copy_from_slice(&flags.to_le_bytes());
    let hash = crate::blake3::hash(&key);
    u64::from_le_bytes(core::array::from_fn(|i| hash[i]))
}
/// All offsets in this module exclude the leading `ROLE_BOOK` byte.
/// A fixed record: links, the indexed fields with the 32-byte provider id in
/// the provider slot, then the exact endpoint as `u8` length and
/// `MAX_PROVIDER` padded bytes (G10, B2), then a protected flag and the two
/// protected digests (Sandbox X6, X11.4).
pub const OFFER_LEN: usize = PROTECTED + 1 + 64;
pub const OFFER_DATA: usize = 32;
pub const RATES_HASH_LEN: usize = 32;
const RATE_BYTES_SAVED: usize = 141 - RATES_HASH_LEN;
pub const PROVIDER_LEN: usize = 209 + RATES_HASH_LEN;
pub const PROVIDER: usize = PROVIDER_LEN + 4;
pub const SIGNED_AT: usize = OFFER_DATA + PROVIDER + 32;
pub const EXPIRES_AT: usize = OFFER_DATA + 458 - RATE_BYTES_SAVED;
pub const FUNDS: usize = OFFER_DATA + 466 - RATE_BYTES_SAVED;
pub const STORED_AT: usize = 515 - RATE_BYTES_SAVED;
pub const SLOT_BACKING: usize = 523 - RATE_BYTES_SAVED;
pub const REMAINING_SLOTS: usize = 539 - RATE_BYTES_SAVED;
pub const REPLAY_HORIZON: usize = 543 - RATE_BYTES_SAVED;
pub const ENDPOINT: usize = 551 - RATE_BYTES_SAVED;
pub const PROTECTED: usize = ENDPOINT + 1 + crate::MAX_PROVIDER;
// Before deploying: magic, init, order counter, funding slot,
// market presence and values.
pub const DEPLOYING: usize = MAGIC.len() + BookInit::LEN + 8 + 1 + 1 + MarketValues::LEN;
pub const OFFER_COUNT: usize = DEPLOYING + 4;
pub const SELLER_ROOT: usize = OFFER_COUNT + 4;
pub const EXPIRY_ROOT: usize = SELLER_ROOT + 4;
pub const LIABILITIES: usize = EXPIRY_ROOT + 4;
pub const FAILED_COUNT: usize = LIABILITIES + 16;
pub const RETAINED_COUNT: usize = FAILED_COUNT + 4;
pub const GROUP_COUNT: usize = RETAINED_COUNT + 4;
pub const BOOSTS_LEN: usize = GROUP_COUNT + 4;
pub const BOOSTS: usize = BOOSTS_LEN + 4;
/// Keep small Books compact, growing the benchmark region in 80-byte steps.
/// A fixed maximum-size header would violate the native Init/FullReplace cap.
const MIN_BOOSTS_CAPACITY: usize = 4_674;
pub const HEADER_LEN: usize = BOOSTS + MIN_BOOSTS_CAPACITY;
pub const BOOSTS_CAPACITY: usize = 9
    + 8
    + 4
    + 24 * 8
    + 26 * (crate::HourTotals::FIXED_LEN + crate::MAX_PRICE_KEYS * crate::HourTotals::KEY_LEN);

pub fn header_len_for_payload(len: usize) -> usize {
    HEADER_LEN
        + len
            .saturating_sub(MIN_BOOSTS_CAPACITY)
            .div_ceil(RetainedBookRecord::LEN)
            * RetainedBookRecord::LEN
}

pub fn header_len(raw: &[u8]) -> Result<usize, DecodeError> {
    let len = u32::read(raw.get(BOOSTS_LEN..BOOSTS).ok_or(DecodeError::Truncated)?) as usize;
    if len > BOOSTS_CAPACITY {
        return Err(DecodeError::Invalid);
    }
    let head = header_len_for_payload(len);
    if head > raw.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(head)
}

/// Byte ranges of the mutable header, used to patch hourly buckets by their
/// existing hour, not to rewrite every historical bucket when one expires.
#[derive(Clone)]
pub struct BoostsLayout {
    pub first_paid: Option<u64>,
    pub hour: u64,
    pub current_start: usize,
    pub current_end: usize,
    pub lazy: bool,
    pub payload_end: usize,
    pub prefix_end: usize,
    pub buckets: Vec<(u64, usize, usize)>,
    pub snapshot_start: usize,
    pub end: usize,
}

pub fn boosts_layout(raw: &[u8]) -> Result<BoostsLayout, DecodeError> {
    let end = header_len(raw)?;
    let len = u32::read(&raw[BOOSTS_LEN..BOOSTS]) as usize;
    let mut r = Reader::new(&raw[BOOSTS..BOOSTS + len]);
    let first_paid: Option<u64> = r.get()?;
    let hour: u64 = r.get()?;
    let current_start = BOOSTS + r.position();
    fn skip_totals(r: &mut Reader<'_>) -> Result<(), DecodeError> {
        r.bytes(crate::HourTotals::FIXED_LEN - 2)?;
        let n = usize::from(r.get::<u16>()?);
        if n > crate::MAX_PRICE_KEYS {
            return Err(DecodeError::Invalid);
        }
        r.bytes(n * crate::HourTotals::KEY_LEN)?;
        Ok(())
    }
    skip_totals(&mut r)?;
    let current_end = BOOSTS + r.position();
    let n = r.get::<u32>()? as usize;
    if n > 24 {
        return Err(DecodeError::Invalid);
    }
    let prefix_end = BOOSTS + r.position();
    let mut buckets = Vec::with_capacity(n);
    for _ in 0..n {
        let start = BOOSTS + r.position();
        let bucket_hour = r.get::<u64>()?;
        if bucket_hour >= hour
            || hour - bucket_hour > 24
            || buckets
                .last()
                .is_some_and(|(previous, _, _)| *previous >= bucket_hour)
        {
            return Err(DecodeError::Invalid);
        }
        skip_totals(&mut r)?;
        buckets.push((bucket_hour, start, BOOSTS + r.position()));
    }
    let snapshot_start = BOOSTS + r.position();
    let lazy = matches!(raw.get(..4), Some(m) if m == LAZY_MAGIC || indexed_magic(m));
    if !lazy {
        skip_totals(&mut r)?;
    }
    let payload_end = BOOSTS + r.position();
    if !r.is_empty() {
        return Err(DecodeError::Invalid);
    }
    Ok(BoostsLayout {
        first_paid,
        hour,
        current_start,
        current_end,
        lazy,
        payload_end,
        prefix_end,
        buckets,
        snapshot_start,
        end,
    })
}
pub const NONE: u32 = u32::MAX;
pub const SELLER_INDEX: usize = 0;
pub const EXPIRY_INDEX: usize = 1;
const ONE_SELLER: u32 = 1 << 31;

/// G8/B2 offer rent reserve in SHELL base units. A fixed offer record adds
/// `OFFER_LEN` bytes at one base unit per byte-second, reserved for twice the
/// offer lifetime; the signed expiry itself is unchanged.
pub const fn offer_rent(offer_lifetime_s: u32) -> u128 {
    OFFER_LEN as u128 * offer_lifetime_s as u128 * 2
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Links {
    pub left: u32,
    pub right: u32,
    pub parent: u32,
    pub height: u32,
    /// Every offer in this expiry subtree belongs to its root's seller.
    pub one_seller: bool,
}

impl Default for Links {
    fn default() -> Self {
        Self {
            left: NONE,
            right: NONE,
            parent: NONE,
            height: 1,
            one_seller: false,
        }
    }
}

impl Links {
    pub fn read(record: &[u8], index: usize) -> Self {
        let at = index * 16;
        let height = u32::read(&record[at + 12..]);
        Self {
            left: u32::read(&record[at..]),
            right: u32::read(&record[at + 4..]),
            parent: u32::read(&record[at + 8..]),
            height: height & !ONE_SELLER,
            one_seller: height & ONE_SELLER != 0,
        }
    }

    pub fn write(self, record: &mut [u8], index: usize) {
        let at = index * 16;
        let height = self.height | if self.one_seller { ONE_SELLER } else { 0 };
        for (field, n) in [self.left, self.right, self.parent, height]
            .into_iter()
            .enumerate()
        {
            record[at + field * 4..at + field * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
    }
}

#[derive(Clone, Debug)]
pub struct Header {
    pub init: BookInit,
    pub order_counter: u64,
    pub fund_next: u8,
    pub market: Option<MarketValues>,
    pub boosts: BookBoosts,
    pub deploying: u32,
    pub offers: u32,
    pub seller_root: u32,
    pub expiry_root: u32,
    pub liabilities: u128,
    pub failed: u32,
    pub retained_count: u32,
    pub group_count: u32,
}

impl Header {
    pub fn decode(raw: &[u8]) -> Result<Self, DecodeError> {
        let mut head = Self::decode_control(raw)?;
        let len = u32::read(&raw[BOOSTS_LEN..]) as usize;
        head.boosts = if raw[..4] == LAZY_MAGIC || indexed_magic(&raw[..4]) {
            BookBoosts::from_lazy_bytes(&raw[BOOSTS..BOOSTS + len])?
        } else {
            BookBoosts::from_bytes(&raw[BOOSTS..BOOSTS + len])?
        };
        if head.boosts.buckets.len() > 24 {
            return Err(DecodeError::Invalid);
        }
        Ok(head)
    }

    /// Callbacks never change Boosts. Keep that fixed region opaque so their
    /// paid recovery budget does not depend on the number of hourly buckets.
    /// The returned `boosts` is a placeholder; callers must preserve the raw
    /// Boosts region and serialize only `encode_control()`.
    pub fn decode_control(raw: &[u8]) -> Result<Self, DecodeError> {
        if raw.len() < HEADER_LEN
            || (raw[..4] != MAGIC && raw[..4] != LAZY_MAGIC && !indexed_magic(&raw[..4]))
        {
            return Err(DecodeError::Invalid);
        }
        let mut r = Reader::new(&raw[4..]);
        // The header includes the validated model name after the hash.
        let shared = r.get()?;
        let init = BookInit {
            shared,
            model_hash: r.get()?,
            model_name: r.get()?,
            flags: r.get()?,
        };
        let order_counter = r.get()?;
        let fund_next = r.get()?;
        let market = match r.get::<u8>()? {
            0 => {
                r.bytes(MarketValues::LEN)?;
                None
            }
            1 => Some(r.get()?),
            _ => return Err(DecodeError::Invalid),
        };
        let deploying = r.get()?;
        let offers = r.get()?;
        let seller_root = r.get()?;
        let expiry_root = r.get()?;
        let liabilities = r.get()?;
        let failed = r.get()?;
        let retained_count = r.get()?;
        let group_count = r.get()?;
        let len = r.get::<u32>()? as usize;
        if len > BOOSTS_CAPACITY {
            return Err(DecodeError::Invalid);
        }
        let h = Self {
            init,
            order_counter,
            fund_next,
            market,
            boosts: BookBoosts::default(),
            deploying,
            offers,
            seller_root,
            expiry_root,
            liabilities,
            failed,
            retained_count,
            group_count,
        };
        let ordinary_end = if raw[..4] == INDEXED_MAGIC {
            referral_tail(raw)?.0
        } else {
            raw.len()
        };
        if ordinary_end
            .checked_sub(h.state_len_at(header_len(raw)?)?)
            .is_none_or(|tail| {
                tail % RetainedBookRecord::LEN != 0
                    || (retained_count as usize)
                        .checked_add(group_count as usize)
                        .is_none_or(|count| tail / RetainedBookRecord::LEN < count)
            })
            || deploying > group_count
            || [seller_root, expiry_root].into_iter().any(|root| {
                if offers == 0 {
                    root != NONE
                } else {
                    root >= offers
                }
            })
        {
            return Err(DecodeError::Invalid);
        }
        Ok(h)
    }

    pub fn state_len(&self) -> Result<usize, DecodeError> {
        self.state_len_at(header_len_for_payload(self.boosts.encoded_len()))
    }

    pub fn state_len_at(&self, header_len: usize) -> Result<usize, DecodeError> {
        header_len
            .checked_add(
                (self.offers as usize)
                    .checked_mul(OFFER_LEN)
                    .ok_or(DecodeError::Invalid)?,
            )
            .and_then(|n| n.checked_add((self.failed as usize).checked_mul(FailedDeploy::LEN)?))
            .ok_or(DecodeError::Invalid)
    }

    pub fn encode_control(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BOOSTS_LEN);
        out.extend_from_slice(&MAGIC);
        self.init.shared.encode(&mut out);
        self.init.model_hash.encode(&mut out);
        self.init.model_name.encode(&mut out);
        self.init.flags.encode(&mut out);
        self.order_counter.encode(&mut out);
        self.fund_next.encode(&mut out);
        match self.market {
            Some(m) => {
                1u8.encode(&mut out);
                m.encode(&mut out);
            }
            None => out.resize(out.len() + 1 + MarketValues::LEN, 0),
        }
        self.deploying.encode(&mut out);
        self.offers.encode(&mut out);
        self.seller_root.encode(&mut out);
        self.expiry_root.encode(&mut out);
        self.liabilities.encode(&mut out);
        self.failed.encode(&mut out);
        self.retained_count.encode(&mut out);
        self.group_count.encode(&mut out);
        out
    }

    /// Fresh contract state has no duplicate logical snapshot.
    pub fn encode_lazy(&self) -> Vec<u8> {
        let mut out = self.encode_control();
        out[..4].copy_from_slice(&LAZY_MAGIC);
        let mut boosts = Vec::new();
        self.boosts.encode_lazy(&mut boosts);
        assert!(boosts.len() <= BOOSTS_CAPACITY);
        (boosts.len() as u32).encode(&mut out);
        out.extend_from_slice(&boosts);
        out.resize(header_len_for_payload(boosts.len()), 0);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_control();
        let boosts = self.boosts.to_bytes();
        assert!(boosts.len() <= BOOSTS_CAPACITY);
        (boosts.len() as u32).encode(&mut out);
        out.extend_from_slice(&boosts);
        out.resize(header_len_for_payload(boosts.len()), 0);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedBookRecord {
    OfferReplay {
        key: [u8; 32],
        signed_at: u64,
        expires_at: u64,
    },
    /// M B5, B14: an in-flight deploy and its original seller handover backing.
    Deploy {
        account: [u8; 32],
        counter: u64,
        handover_backing: u128,
    },
    /// M B5/B14: original backing, authenticated with the failed deploy's terms.
    FailedBacking {
        account: [u8; 32],
        handover_backing: u128,
    },
    /// Sandbox X7.1: an installed one-use referral purchase commitment bound
    /// to its authorization, `SHA-256(key || purchase_sha256)` with the key of
    /// the same notification's `ReferralAuthorization`, the account id of its
    /// source Order (a full address `id || id`), the Order's paid end and
    /// whether B4 consumed it.
    ReferralPurchase {
        binding: [u8; 32],
        lease: [u8; 32],
        ends_at: u64,
        consumed: bool,
    },
    /// Sandbox X7.1: the one-use key `SHA-256(buyer_wallet || authorization_id)`
    /// of an installed referral, the account id of its beneficiary wallet and
    /// the Order's paid end.
    ReferralAuthorization {
        key: [u8; 32],
        beneficiary: [u8; 32],
        ends_at: u64,
    },
    /// Sandbox X7: immutable beneficiary attribution for a native covered Stream.
    CoveredStream {
        account: [u8; 32],
        beneficiary: [u8; 32],
        referral_bp: u32,
    },
    /// Sandbox X11.1, Extensions B5: part `part` of the exact original
    /// extended S1 of the Stream `account` deployed under `counter`: `len`
    /// bytes of `bytes`. B5 retains every part before the deploy intent.
    StreamInit {
        account: [u8; 32],
        counter: u64,
        part: u16,
        len: u8,
        bytes: [u8; STREAM_INIT_PART],
    },
    /// B §5: the mining_root's newest eligibility window of the provider
    /// `endpoint` (provider id): from `admitted_epoch` until `removed_epoch`
    /// (`u64::MAX` when not removed).
    MiningEligibility {
        endpoint: [u8; 32],
        admitted_epoch: u64,
        removed_epoch: u64,
    },
    /// B §5, one per Book: the last root eligibility change `seq` the
    /// records hold. `stale` when the Book missed a change; while `reading`
    /// it is reading the root's list as of that change, next from `next`.
    EligibilitySync {
        seq: u64,
        stale: bool,
        reading: Option<u64>,
        next: u32,
    },
}

/// BK10: a sorted compact directory entry for one outstanding deployment.
/// The group's unmodified 80-byte S1 records follow all directory entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployGroup {
    pub account: [u8; 32],
    pub counter: u64,
    pub backing: u128,
    pub parts: u16,
    pub covered: bool,
    pub pending: bool,
}

impl DeployGroup {
    pub const LEN: usize = RetainedBookRecord::LEN;
    pub fn body_len(self) -> usize {
        (usize::from(self.parts) + usize::from(self.covered)) * Self::LEN
    }
    pub fn read(raw: &[u8]) -> Result<Self, DecodeError> {
        if raw.len() != Self::LEN
            || !matches!(raw[0], 2 | 15)
            || raw[59] > 1
            || raw[60..].iter().any(|b| *b != 0)
            || (raw[0] == 15 && raw[59] != 0)
        {
            return Err(DecodeError::Invalid);
        }
        Ok(Self {
            pending: raw[0] == 2,
            account: raw[1..33].try_into().unwrap(),
            counter: u64::read(&raw[33..41]),
            backing: u128::read(&raw[41..57]),
            parts: u16::read(&raw[57..59]),
            covered: raw[59] != 0,
        })
    }
    pub fn write(self, out: &mut Vec<u8>) {
        out.push(if self.pending { 2 } else { 15 });
        out.extend_from_slice(&self.account);
        self.counter.encode(out);
        self.backing.encode(out);
        self.parts.encode(out);
        out.push(u8::from(self.covered));
        out.extend_from_slice(&[0; 20]);
    }
    pub fn record(self) -> RetainedBookRecord {
        if self.pending {
            RetainedBookRecord::Deploy {
                account: self.account,
                counter: self.counter,
                handover_backing: self.backing,
            }
        } else {
            RetainedBookRecord::FailedBacking {
                account: self.account,
                handover_backing: self.backing,
            }
        }
    }
}

/// The S1 bytes one `StreamInit` record holds.
pub const STREAM_INIT_PART: usize = RetainedBookRecord::LEN - 1 - 32 - 8 - 2 - 1;

/// Sandbox X11.1: the `StreamInit` records of the exact S1 `init` of the
/// Stream `account` under `counter`, in part order.
pub fn stream_init_records(
    account: [u8; 32],
    counter: u64,
    init: &[u8],
) -> Vec<RetainedBookRecord> {
    init.chunks(STREAM_INIT_PART)
        .enumerate()
        .map(|(part, chunk)| {
            let mut bytes = [0; STREAM_INIT_PART];
            bytes[..chunk.len()].copy_from_slice(chunk);
            RetainedBookRecord::StreamInit {
                account,
                counter,
                part: u16::try_from(part).expect("native init part fits"),
                len: chunk.len() as u8,
                bytes,
            }
        })
        .collect()
}

/// Sandbox X11.1: the Stream account id and exact S1 bytes that `records`
/// retain for `counter`; none when no complete part sequence is retained.
pub fn stream_init(records: &[RetainedBookRecord], counter: u64) -> Option<([u8; 32], Vec<u8>)> {
    let mut parts: Vec<_> = records
        .iter()
        .filter_map(|record| match *record {
            RetainedBookRecord::StreamInit {
                account,
                counter: c,
                part,
                len,
                bytes,
            } if c == counter => Some((part, account, bytes.get(..len as usize)?.to_vec())),
            _ => None,
        })
        .collect();
    parts.sort_by_key(|p| p.0);
    let account = parts.first()?.1;
    let mut init = Vec::new();
    for (n, (part, a, bytes)) in parts.into_iter().enumerate() {
        if usize::from(part) != n || a != account {
            return None;
        }
        init.extend(bytes);
    }
    Some((account, init))
}

impl RetainedBookRecord {
    pub const LEN: usize = 80;

    pub fn read(raw: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(raw);
        let tag = r.get::<u8>()?;
        let key = r.get::<[u8; 32]>()?;
        match tag {
            1 => Ok(Self::OfferReplay {
                key,
                signed_at: r.get()?,
                expires_at: r.get()?,
            }),
            2 => Ok(Self::Deploy {
                account: key,
                counter: r.get()?,
                handover_backing: r.get()?,
            }),
            // These tails formerly held payment progress. Do not silently
            // reinterpret a legacy obligation as a fresh unpaid allocation.
            15 if raw
                .get(49..Self::LEN)
                .is_some_and(|tail| tail.iter().all(|b| *b == 0)) =>
            {
                Ok(Self::FailedBacking {
                    account: key,
                    handover_backing: r.get()?,
                })
            }
            6 => Ok(Self::ReferralPurchase {
                binding: key,
                lease: r.get()?,
                ends_at: r.get()?,
                consumed: r.get()?,
            }),
            16 if raw
                .get(69..Self::LEN)
                .is_some_and(|tail| tail.iter().all(|b| *b == 0)) =>
            {
                Ok(Self::CoveredStream {
                    account: key,
                    beneficiary: r.get()?,
                    referral_bp: r.get()?,
                })
            }
            11 => Ok(Self::StreamInit {
                account: key,
                counter: r.get()?,
                part: r.get()?,
                len: r.get()?,
                bytes: r.get()?,
            }),
            13 => Ok(Self::MiningEligibility {
                endpoint: key,
                admitted_epoch: r.get()?,
                removed_epoch: r.get()?,
            }),
            14 if key == [0; 32] => Ok(Self::EligibilitySync {
                seq: r.get()?,
                stale: r.get()?,
                reading: r.get()?,
                next: r.get()?,
            }),
            7 => Ok(Self::ReferralAuthorization {
                key,
                beneficiary: r.get()?,
                ends_at: r.get()?,
            }),
            _ => Err(DecodeError::Invalid),
        }
    }

    pub fn write(self, out: &mut Vec<u8>) {
        let end = out.len() + Self::LEN;
        match self {
            Self::OfferReplay {
                key,
                signed_at,
                expires_at,
            } => {
                1u8.encode(out);
                key.encode(out);
                signed_at.encode(out);
                expires_at.encode(out);
            }
            Self::Deploy {
                account,
                counter,
                handover_backing,
            } => {
                2u8.encode(out);
                account.encode(out);
                counter.encode(out);
                handover_backing.encode(out);
            }
            Self::FailedBacking {
                account,
                handover_backing,
            } => {
                15u8.encode(out);
                account.encode(out);
                handover_backing.encode(out);
            }
            Self::ReferralPurchase {
                binding,
                lease,
                ends_at,
                consumed,
            } => {
                6u8.encode(out);
                binding.encode(out);
                lease.encode(out);
                ends_at.encode(out);
                consumed.encode(out);
            }
            Self::ReferralAuthorization {
                key,
                beneficiary,
                ends_at,
            } => {
                7u8.encode(out);
                key.encode(out);
                beneficiary.encode(out);
                ends_at.encode(out);
            }
            Self::CoveredStream {
                account,
                beneficiary,
                referral_bp,
            } => {
                16u8.encode(out);
                account.encode(out);
                beneficiary.encode(out);
                referral_bp.encode(out);
            }
            Self::StreamInit {
                account,
                counter,
                part,
                len,
                bytes,
            } => {
                11u8.encode(out);
                account.encode(out);
                counter.encode(out);
                part.encode(out);
                len.encode(out);
                bytes.encode(out);
            }
            Self::MiningEligibility {
                endpoint,
                admitted_epoch,
                removed_epoch,
            } => {
                13u8.encode(out);
                endpoint.encode(out);
                admitted_epoch.encode(out);
                removed_epoch.encode(out);
            }
            Self::EligibilitySync {
                seq,
                stale,
                reading,
                next,
            } => {
                14u8.encode(out);
                [0u8; 32].encode(out);
                seq.encode(out);
                stale.encode(out);
                reading.encode(out);
                next.encode(out);
            }
        }
        out.resize(end, 0);
    }
}

/// Fixed provider padding keeps every subsequent field at one offset.
pub fn offer_record(o: &StoredOffer) -> Vec<u8> {
    assert!(o.provider.len() <= crate::MAX_PROVIDER);
    let mut out = vec![0; OFFER_DATA];
    Links::default().write(&mut out, SELLER_INDEX);
    Links::default().write(&mut out, EXPIRY_INDEX);
    o.seller_wallet.encode(&mut out);
    o.wallet_pubkey.encode(&mut out);
    o.registration.encode(&mut out);
    o.rates_sha256.encode(&mut out);
    32u32.encode(&mut out);
    out.extend_from_slice(&o.provider_id);
    o.signed_at.encode(&mut out);
    o.offer_sig.encode(&mut out);
    o.expires_at.encode(&mut out);
    o.funds.encode(&mut out);
    o.eligible.encode(&mut out);
    o.stored_at.encode(&mut out);
    o.slot_backing.encode(&mut out);
    o.remaining_slots.encode(&mut out);
    o.replay_horizon.encode(&mut out);
    out.push(o.provider.len() as u8);
    out.extend_from_slice(&o.provider);
    out.resize(PROTECTED, 0);
    o.protected.encode(&mut out);
    out.resize(OFFER_LEN, 0);
    out
}

pub fn read_offer(raw: &[u8]) -> Result<StoredOffer, DecodeError> {
    if raw.len() != OFFER_LEN {
        return Err(DecodeError::Invalid);
    }
    let mut r = Reader::new(&raw[OFFER_DATA..]);
    let seller_wallet = r.get()?;
    let wallet_pubkey = r.get()?;
    let registration = r.get()?;
    let rates_sha256 = r.get()?;
    if r.get::<u32>()? != 32 {
        return Err(DecodeError::Invalid);
    }
    let provider_id = r.get()?;
    let len = usize::from(raw[ENDPOINT]);
    let provider = raw[ENDPOINT + 1..ENDPOINT + 1 + len].to_vec();
    Ok(StoredOffer {
        seller_wallet,
        provider_id,
        wallet_pubkey,
        registration,
        provider,
        rates_sha256,
        signed_at: r.get()?,
        offer_sig: r.get()?,
        expires_at: r.get()?,
        funds: r.get()?,
        eligible: r.get()?,
        stored_at: r.get()?,
        slot_backing: r.get()?,
        remaining_slots: r.get()?,
        replay_horizon: r.get()?,
        protected: Reader::new(&raw[PROTECTED..]).get()?,
    })
}

pub fn offer_provider(raw: &[u8]) -> Result<&[u8], DecodeError> {
    let len = u32::read(&raw[OFFER_DATA + PROVIDER_LEN..]) as usize;
    let padded = &raw[OFFER_DATA + PROVIDER..OFFER_DATA + PROVIDER + 32];
    padded.get(..len).ok_or(DecodeError::Invalid)
}

fn seller_key(offer: &StoredOffer) -> (crate::Address, &[u8]) {
    (offer.seller_wallet, &offer.provider_id)
}

fn balanced(records: &mut [Vec<u8>], order: &[u32], index: usize, parent: u32) -> (u32, u32) {
    if order.is_empty() {
        return (NONE, 0);
    }
    let mid = order.len() / 2;
    let node = order[mid];
    let (left, lh) = balanced(records, &order[..mid], index, node);
    let (right, rh) = balanced(records, &order[mid + 1..], index, node);
    let height = 1 + lh.max(rh);
    let seller = &records[node as usize][OFFER_DATA..OFFER_DATA + 64];
    let one_seller = index == EXPIRY_INDEX
        && [left, right].into_iter().all(|child| {
            child == NONE || {
                let record = &records[child as usize];
                Links::read(record, index).one_seller
                    && &record[OFFER_DATA..OFFER_DATA + 64] == seller
            }
        });
    Links {
        left,
        right,
        parent,
        height,
        one_seller,
    }
    .write(&mut records[node as usize], index);
    (node, height)
}

pub fn encode_snapshot(b: &BookState, out: &mut Vec<u8>) {
    encode_snapshot_mode(b, out, false, false);
}
pub fn encode_snapshot_lazy(b: &BookState, out: &mut Vec<u8>) {
    encode_snapshot_mode(b, out, true, false);
}
pub fn encode_snapshot_indexed(b: &BookState, out: &mut Vec<u8>) {
    encode_snapshot_mode(b, out, true, true);
}
fn encode_snapshot_mode(b: &BookState, out: &mut Vec<u8>, lazy: bool, indexed: bool) {
    let mut offers: Vec<_> = b.offers.iter().collect();
    offers.sort_unstable_by_key(|o| seller_key(o));
    let mut records: Vec<_> = offers.iter().map(|o| offer_record(o)).collect();
    let mut order: Vec<_> = (0..records.len() as u32).collect();
    let seller_root = balanced(&mut records, &order, SELLER_INDEX, NONE).0;
    order.sort_unstable_by_key(|&n| {
        (
            offers[n as usize].expires_at,
            seller_key(offers[n as usize]),
        )
    });
    let expiry_root = balanced(&mut records, &order, EXPIRY_INDEX, NONE).0;
    let liabilities = offers
        .iter()
        .map(|o| o.funds)
        .chain(b.failed.0.iter().map(|f| f.amount))
        .try_fold(0u128, u128::checked_add)
        .expect("book liabilities overflow");
    use alloc::collections::BTreeMap;
    let mut groups = BTreeMap::<
        [u8; 32],
        (
            DeployGroup,
            Vec<RetainedBookRecord>,
            Option<RetainedBookRecord>,
        ),
    >::new();
    for &record in &b.retained {
        let (account, counter, backing, pending) = match record {
            RetainedBookRecord::Deploy {
                account,
                counter,
                handover_backing,
            } => (account, counter, handover_backing, true),
            RetainedBookRecord::FailedBacking {
                account,
                handover_backing,
            } => (account, 0, handover_backing, false),
            _ => continue,
        };
        groups.insert(
            account,
            (
                DeployGroup {
                    account,
                    counter,
                    backing,
                    parts: 0,
                    covered: false,
                    pending,
                },
                Vec::new(),
                None,
            ),
        );
    }
    let mut ordinary = Vec::new();
    let mut active = BTreeMap::new();
    let mut referrals = Vec::new();
    let mut previous_purchase = None;
    for &record in &b.retained {
        if indexed {
            match record {
                RetainedBookRecord::ReferralPurchase {
                    binding,
                    lease,
                    ends_at,
                    consumed,
                } => {
                    assert!(
                        previous_purchase
                            .replace((binding, lease, ends_at, consumed))
                            .is_none(),
                        "unpaired referral"
                    );
                    continue;
                }
                RetainedBookRecord::ReferralAuthorization {
                    key,
                    beneficiary,
                    ends_at,
                } => {
                    let (binding, lease, paid_end, consumed) =
                        previous_purchase.take().expect("unpaired referral");
                    assert_eq!(paid_end, ends_at, "referral pair expiry");
                    referrals.push(ReferralPair {
                        key,
                        binding,
                        lease,
                        beneficiary,
                        ends_at,
                        consumed,
                    });
                    continue;
                }
                _ => assert!(previous_purchase.is_none(), "unpaired referral"),
            }
        }

        match record {
            RetainedBookRecord::Deploy { .. } | RetainedBookRecord::FailedBacking { .. } => (),
            RetainedBookRecord::StreamInit {
                account, counter, ..
            } if groups.contains_key(&account) => {
                let (g, parts, _) = groups.get_mut(&account).unwrap();
                if !g.pending {
                    g.counter = counter;
                }
                parts.push(record);
            }
            RetainedBookRecord::CoveredStream { account, .. }
                if groups.get(&account).is_some_and(|(g, _, _)| g.pending) =>
            {
                groups.get_mut(&account).unwrap().2 = Some(record);
            }
            RetainedBookRecord::CoveredStream { account, .. } if indexed => {
                assert!(!groups.contains_key(&account), "duplicate covered group");
                assert!(
                    active.insert(account, record).is_none(),
                    "duplicate coverage"
                );
            }
            _ => ordinary.push(record),
        }
    }
    for (g, parts, covered) in groups.values_mut() {
        parts.sort_by_key(|r| match r {
            RetainedBookRecord::StreamInit { part, .. } => *part,
            _ => 0,
        });
        g.parts = parts.len().try_into().expect("group parts");
        g.covered = covered.is_some();
    }
    let h = Header {
        init: b.init,
        order_counter: b.order_counter,
        fund_next: b.fund_next,
        market: b.market,
        boosts: b.boosts.clone(),
        deploying: b.deploying,
        offers: records.len() as u32,
        seller_root,
        expiry_root,
        liabilities,
        failed: b.failed.0.len() as u32,
        retained_count: ordinary.len() as u32,
        group_count: (groups.len() + active.len()) as u32,
    };
    let mut header = if lazy { h.encode_lazy() } else { h.encode() };
    if indexed {
        header[..4].copy_from_slice(&INDEXED_MAGIC);
    }
    out.extend_from_slice(&header);
    for record in records {
        out.extend_from_slice(&record);
    }
    for f in &b.failed.0 {
        f.encode(out);
    }
    for record in ordinary {
        record.write(out);
    }
    let mut active = active.into_iter().peekable();
    for (account, (g, _, _)) in &groups {
        while active.peek().is_some_and(|(key, _)| key < account) {
            active.next().unwrap().1.write(out);
        }
        g.write(out);
    }
    for (_, record) in active {
        record.write(out);
    }
    for (_, parts, covered) in groups.into_values() {
        if let Some(record) = covered {
            record.write(out);
        }
        for record in parts {
            record.write(out);
        }
    }
    if indexed {
        assert!(previous_purchase.is_none(), "unpaired referral");
        referrals.sort_unstable_by_key(|r| r.key);
        assert!(
            referrals.windows(2).all(|p| p[0].key < p[1].key),
            "duplicate referral"
        );
        for pair in &referrals {
            pair.write(out);
        }
        let mut expiry: Vec<_> = referrals.iter().map(ReferralPair::expiry).collect();
        expiry.sort_unstable();
        for row in expiry {
            out.extend_from_slice(&row);
        }
        (referrals.len() as u32).encode(out);
    }
}

pub fn decode_snapshot(raw: &[u8]) -> Result<BookState, DecodeError> {
    let h = Header::decode(raw)?;
    let mut offers = Vec::with_capacity(h.offers as usize);
    let mut at = header_len(raw)?;
    for _ in 0..h.offers {
        offers.push(read_offer(&raw[at..at + OFFER_LEN])?);
        at += OFFER_LEN;
    }
    offers.sort_unstable_by(|a, b| seller_key(a).cmp(&seller_key(b)));
    let referral_layout = if raw[..4] == INDEXED_MAGIC {
        Some(referral_tail(raw)?)
    } else {
        None
    };
    let section_end = referral_layout.map_or(raw.len(), |(start, _, _)| start);
    let mut r = Reader::new(raw.get(at..section_end).ok_or(DecodeError::Invalid)?);
    let mut failed = Vec::with_capacity(h.failed as usize);
    for _ in 0..h.failed {
        failed.push(r.get::<FailedDeploy>()?);
    }
    let mut retained = Vec::new();
    for _ in 0..h.retained_count {
        let record = RetainedBookRecord::read(r.bytes(RetainedBookRecord::LEN)?)?;
        if indexed_magic(&raw[..4]) && matches!(record, RetainedBookRecord::CoveredStream { .. }) {
            return Err(DecodeError::Invalid);
        }
        if raw[..4] == INDEXED_MAGIC
            && matches!(
                record,
                RetainedBookRecord::ReferralPurchase { .. }
                    | RetainedBookRecord::ReferralAuthorization { .. }
            )
        {
            return Err(DecodeError::Invalid);
        }
        retained.push(record);
    }
    if let Some((start, expiry_at, count)) = referral_layout {
        let mut previous = None;
        let mut expiry = Vec::with_capacity(count);
        for n in 0..count {
            let at = start + n * REFERRAL_PAIR_LEN;
            let pair = ReferralPair::read(&raw[at..at + REFERRAL_PAIR_LEN])?;
            if previous.is_some_and(|key| key >= pair.key) {
                return Err(DecodeError::Invalid);
            }
            previous = Some(pair.key);
            expiry.push(pair.expiry());
            retained.extend(pair.records());
        }
        expiry.sort_unstable();
        for (n, row) in expiry.iter().enumerate() {
            let at = expiry_at + n * REFERRAL_EXPIRY_LEN;
            if &raw[at..at + REFERRAL_EXPIRY_LEN] != row {
                return Err(DecodeError::Invalid);
            }
        }
    }
    let mut groups = Vec::with_capacity(h.group_count as usize);
    let mut deploying = 0u32;
    let indexed = indexed_magic(&raw[..4]);
    let mut previous = None;
    for _ in 0..h.group_count {
        let entry = r.bytes(DeployGroup::LEN)?;
        let account: [u8; 32] = entry[1..33].try_into().unwrap();
        if previous.is_some_and(|old| old >= account) {
            return Err(DecodeError::Invalid);
        }
        previous = Some(account);
        if indexed && entry[0] == 16 {
            groups.push((None, Some(RetainedBookRecord::read(entry)?)));
        } else {
            let g = DeployGroup::read(entry)?;
            if g.pending {
                deploying += 1;
            }
            groups.push((Some(g), None));
        }
    }
    for (group, coverage) in groups {
        let Some(g) = group else {
            retained.push(coverage.unwrap());
            continue;
        };
        retained.push(g.record());
        if g.covered {
            let record = RetainedBookRecord::read(r.bytes(RetainedBookRecord::LEN)?)?;
            if !matches!(record,RetainedBookRecord::CoveredStream{account,..} if account==g.account)
            {
                return Err(DecodeError::Invalid);
            }
            retained.push(record);
        }
        for i in 0..g.parts {
            let record = RetainedBookRecord::read(r.bytes(RetainedBookRecord::LEN)?)?;
            if !matches!(record,RetainedBookRecord::StreamInit{account,counter,part,..} if account==g.account&&counter==g.counter&&part==i)
            {
                return Err(DecodeError::Invalid);
            }
            retained.push(record);
        }
    }
    if deploying != h.deploying || !r.is_empty() {
        return Err(DecodeError::Invalid);
    }
    Ok(BookState {
        init: h.init,
        offers,
        order_counter: h.order_counter,
        fund_next: h.fund_next,
        market: h.market,
        boosts: h.boosts,
        deploying,
        failed: FailedDeploys(failed),
        retained,
    })
}

//! Version 3 book storage. Contracts read the fixed header and indexed records
//! lazily; `BookState` remains the complete, convenient off-chain snapshot.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec::Fixed;
use crate::{
    BookBoosts, BookInit, BookState, Decode, DecodeError, Encode, FailedDeploy, FailedDeploys,
    MarketValues, Reader, StoredOffer,
};

pub const MAGIC: [u8; 4] = *b"BK3\0";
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
pub const PROVIDER_LEN: usize = 233;
pub const PROVIDER: usize = 237;
pub const EXPIRES_AT: usize = OFFER_DATA + 345;
pub const FUNDS: usize = OFFER_DATA + 353;
pub const STORED_AT: usize = 402;
pub const SLOT_BACKING: usize = 410;
pub const REMAINING_SLOTS: usize = 426;
pub const REPLAY_HORIZON: usize = 430;
pub const ENDPOINT: usize = 438;
pub const PROTECTED: usize = ENDPOINT + 1 + crate::MAX_PROVIDER;
// Before deploying: magic, init, order counter, funding slot,
// market presence and values.
pub const DEPLOYING: usize = MAGIC.len() + BookInit::LEN - 32 + 8 + 1 + 1 + MarketValues::LEN;
pub const OFFER_COUNT: usize = DEPLOYING + 4;
pub const SELLER_ROOT: usize = OFFER_COUNT + 4;
pub const EXPIRY_ROOT: usize = SELLER_ROOT + 4;
pub const LIABILITIES: usize = EXPIRY_ROOT + 4;
pub const FAILED_COUNT: usize = LIABILITIES + 16;
pub const BOOSTS_LEN: usize = FAILED_COUNT + 4;
pub const BOOSTS: usize = BOOSTS_LEN + 2;
/// 24 closed hourly buckets with their seller classes (Sandbox X7.2), the
/// current hour and the snapshot, rounded up to keep the header length's
/// residue modulo the 80-byte retained record.
pub const BOOSTS_CAPACITY: usize = 3_640;
pub const HEADER_LEN: usize = BOOSTS + BOOSTS_CAPACITY;
pub const NONE: u32 = u32::MAX;
pub const SELLER_INDEX: usize = 0;
pub const EXPIRY_INDEX: usize = 1;
const ONE_SELLER: u32 = 1 << 31;

/// G8 offer rent in SHELL base units. A fixed offer record adds `OFFER_LEN`
/// bytes at the SDK stand's rate of one base unit per byte-second.
pub const fn offer_rent(offer_lifetime_s: u32) -> u128 {
    OFFER_LEN as u128 * offer_lifetime_s as u128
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
}

impl Header {
    pub fn decode(raw: &[u8]) -> Result<Self, DecodeError> {
        let mut head = Self::decode_control(raw)?;
        let len = usize::from(u16::read(&raw[BOOSTS_LEN..]));
        head.boosts = BookBoosts::from_bytes(&raw[BOOSTS..BOOSTS + len])?;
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
        if raw.len() < HEADER_LEN || raw[..4] != MAGIC {
            return Err(DecodeError::Invalid);
        }
        let mut r = Reader::new(&raw[4..]);
        // Preserve the deployed BK3 fixed prefix. Explicit Root metadata
        // uses the last32 bytes of the existing padded Boosts header region.
        let gosh = r.get()?;
        let ids = r.get()?;
        let root_account = raw[HEADER_LEN - 32..HEADER_LEN]
            .try_into()
            .map_err(|_| DecodeError::Invalid)?;
        let init = BookInit {
            shared: crate::Shared {
                gosh,
                ids,
                root_account,
            },
            model_hash: r.get()?,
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
        let len = usize::from(r.get::<u16>()?);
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
        };
        if raw
            .len()
            .checked_sub(h.state_len()?)
            .is_none_or(|tail| tail % RetainedBookRecord::LEN != 0)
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
        HEADER_LEN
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
        self.init.shared.gosh.encode(&mut out);
        self.init.shared.ids.encode(&mut out);
        self.init.model_hash.encode(&mut out);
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
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_control();
        let boosts = self.boosts.to_bytes();
        assert!(boosts.len() <= BOOSTS_CAPACITY - 32);
        (boosts.len() as u16).encode(&mut out);
        out.extend_from_slice(&boosts);
        out.resize(HEADER_LEN, 0);
        out[HEADER_LEN - 32..HEADER_LEN].copy_from_slice(&self.init.shared.root_account);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedBookRecord {
    // Historical v7 snapshots. Fixed Book contracts never execute these effects.
    LegacyStreamReserve {
        account: [u8; 32],
        amount: u128,
        handler: u64,
        sent: bool,
    },
    LegacyFailedBacking {
        account: [u8; 32],
        handover_backing: u128,
        paid: u128,
        pending: u64,
        sends: u32,
    },
    LegacyCoveredStream {
        account: [u8; 32],
        beneficiary: [u8; 32],
        referral_bp: u32,
        outstanding: u64,
        ended: bool,
    },
    LegacyReferralJoin {
        account: [u8; 32],
        n: u64,
        entitlement: u128,
        state: u8,
    },
    LegacyReferralPayout {
        account: [u8; 32],
        n: u64,
        amount: u128,
        refused: bool,
    },
    LegacyOfferReturn {
        seller: [u8; 32],
        identity: [u8; 16],
        signed_at: u64,
        amount: u128,
        refused: bool,
    },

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
        part: u8,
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

/// The S1 bytes one `StreamInit` record holds.
pub const STREAM_INIT_PART: usize = RetainedBookRecord::LEN - 1 - 32 - 8 - 1 - 1;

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
                part: part as u8,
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
            12 => Ok(Self::LegacyOfferReturn {
                seller: key,
                identity: r.get()?,
                signed_at: r.get()?,
                amount: r.get()?,
                refused: r.get()?,
            }),
            10 => Ok(Self::LegacyReferralPayout {
                account: key,
                n: r.get()?,
                amount: r.get()?,
                refused: r.get()?,
            }),
            9 => Ok(Self::LegacyReferralJoin {
                account: key,
                n: r.get()?,
                entitlement: r.get()?,
                state: r.get()?,
            }),
            8 => Ok(Self::LegacyCoveredStream {
                account: key,
                beneficiary: r.get()?,
                referral_bp: r.get()?,
                outstanding: r.get()?,
                ended: r.get()?,
            }),
            5 => Ok(Self::LegacyFailedBacking {
                account: key,
                handover_backing: r.get()?,
                paid: r.get()?,
                pending: r.get()?,
                sends: r.get()?,
            }),
            3 => Ok(Self::LegacyStreamReserve {
                account: key,
                amount: r.get()?,
                handler: r.get()?,
                sent: r.get()?,
            }),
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
            Self::LegacyStreamReserve {
                account,
                amount,
                handler,
                sent,
            } => {
                3u8.encode(out);
                account.encode(out);
                amount.encode(out);
                handler.encode(out);
                sent.encode(out);
            }
            Self::LegacyFailedBacking {
                account,
                handover_backing,
                paid,
                pending,
                sends,
            } => {
                5u8.encode(out);
                account.encode(out);
                handover_backing.encode(out);
                paid.encode(out);
                pending.encode(out);
                sends.encode(out);
            }
            Self::LegacyCoveredStream {
                account,
                beneficiary,
                referral_bp,
                outstanding,
                ended,
            } => {
                8u8.encode(out);
                account.encode(out);
                beneficiary.encode(out);
                referral_bp.encode(out);
                outstanding.encode(out);
                ended.encode(out);
            }
            Self::LegacyReferralJoin {
                account,
                n,
                entitlement,
                state,
            } => {
                9u8.encode(out);
                account.encode(out);
                n.encode(out);
                entitlement.encode(out);
                state.encode(out);
            }
            Self::LegacyReferralPayout {
                account,
                n,
                amount,
                refused,
            } => {
                10u8.encode(out);
                account.encode(out);
                n.encode(out);
                amount.encode(out);
                refused.encode(out);
            }
            Self::LegacyOfferReturn {
                seller,
                identity,
                signed_at,
                amount,
                refused,
            } => {
                12u8.encode(out);
                seller.encode(out);
                identity.encode(out);
                signed_at.encode(out);
                amount.encode(out);
                refused.encode(out);
            }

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
    pub fn legacy_liability(self) -> u128 {
        match self {
            Self::LegacyStreamReserve {
                amount,
                sent: false,
                ..
            } => amount,
            Self::LegacyReferralPayout { amount, .. } => amount,
            Self::LegacyOfferReturn {
                amount,
                refused: true,
                ..
            } => amount,
            _ => 0,
        }
    }
}

/// Fixed provider padding keeps every subsequent field at one offset.
pub fn offer_record(o: &StoredOffer) -> Vec<u8> {
    assert!(o.offer.provider.len() <= crate::MAX_PROVIDER);
    let mut out = vec![0; OFFER_DATA];
    Links::default().write(&mut out, SELLER_INDEX);
    Links::default().write(&mut out, EXPIRY_INDEX);
    o.seller_wallet.encode(&mut out);
    o.wallet_pubkey.encode(&mut out);
    o.registration.encode(&mut out);
    o.offer.prices.encode(&mut out);
    32u32.encode(&mut out);
    out.extend_from_slice(&o.provider_id);
    o.offer.context_length.encode(&mut out);
    o.signed_at.encode(&mut out);
    o.offer_sig.encode(&mut out);
    o.expires_at.encode(&mut out);
    o.funds.encode(&mut out);
    o.eligible.encode(&mut out);
    o.stored_at.encode(&mut out);
    o.slot_backing.encode(&mut out);
    o.remaining_slots.encode(&mut out);
    o.replay_horizon.encode(&mut out);
    out.push(o.offer.provider.len() as u8);
    out.extend_from_slice(&o.offer.provider);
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
    let prices = r.get()?;
    if r.get::<u32>()? != 32 {
        return Err(DecodeError::Invalid);
    }
    let provider_id = r.get()?;
    let len = usize::from(raw[ENDPOINT]);
    let provider = raw[ENDPOINT + 1..ENDPOINT + 1 + len].to_vec();
    let context_length = r.get()?;
    Ok(StoredOffer {
        seller_wallet,
        provider_id,
        wallet_pubkey,
        registration,
        offer: crate::Offer {
            prices,
            provider,
            context_length,
        },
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
        .chain(b.retained.iter().map(|r| r.legacy_liability()))
        .try_fold(0u128, u128::checked_add)
        .expect("book liabilities overflow");
    let h = Header {
        init: b.init,
        order_counter: b.order_counter,
        fund_next: b.fund_next,
        market: b.market,
        boosts: b.boosts.clone(),
        deploying: b
            .deploying
            .checked_sub(
                b.retained
                    .iter()
                    .filter(|record| matches!(record, RetainedBookRecord::Deploy { .. }))
                    .count() as u32,
            )
            .expect("book deploy count"),
        offers: records.len() as u32,
        seller_root,
        expiry_root,
        liabilities,
        failed: b.failed.0.len() as u32,
    };
    out.extend_from_slice(&h.encode());
    for record in records {
        out.extend_from_slice(&record);
    }
    for f in &b.failed.0 {
        f.encode(out);
    }
    for record in &b.retained {
        record.write(out);
    }
}

pub fn decode_snapshot(raw: &[u8]) -> Result<BookState, DecodeError> {
    let h = Header::decode(raw)?;
    let mut offers = Vec::with_capacity(h.offers as usize);
    let mut at = HEADER_LEN;
    for _ in 0..h.offers {
        offers.push(read_offer(&raw[at..at + OFFER_LEN])?);
        at += OFFER_LEN;
    }
    offers.sort_unstable_by(|a, b| seller_key(a).cmp(&seller_key(b)));
    let mut r = Reader::new(&raw[at..]);
    let mut failed = Vec::with_capacity(h.failed as usize);
    for _ in 0..h.failed {
        failed.push(r.get::<FailedDeploy>()?);
    }
    let mut retained = Vec::new();
    let mut deploying = h.deploying;
    while !r.is_empty() {
        let record = RetainedBookRecord::read(r.bytes(RetainedBookRecord::LEN)?)?;
        if matches!(record, RetainedBookRecord::Deploy { .. }) {
            deploying = deploying.checked_add(1).ok_or(DecodeError::Invalid)?;
        }
        retained.push(record);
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

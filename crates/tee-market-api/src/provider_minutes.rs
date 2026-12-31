//! Feature-only companion for the existing 300-second paid aggregate.
//! No default ABI/method or Stream/Wallet/Boosts dispatch changes here.
//! Preserve one original Tap/claim row: choose eligible minute amounts
//! first, then sum once, never calculate or round a reward per minute.
//!
//! The Stream must fill buckets from native authenticated settlement time,
//! not invoice/client timestamps. Its actual flush chain time caps terminal
//! partial minutes; never extrapolate a future end. The Wallet preserves
//! this authenticated envelope. Native provider authority/context validation
//! is an external receiver prerequisite, not proof by a caller's flags.

use crate::{
    BoostsPaidArgs, Decode, DecodeError, Encode, EpochTotals, PaidArgs, Reader, MINING_EPOCH_S,
};
use alloc::vec::Vec;

pub const MINUTE_SECONDS: u64 = 60;
pub const MINUTE_COUNT: usize = 5;
pub const MINUTE_TOTAL_BYTES: usize = 64;
pub const MINUTE_BUCKET_BYTES: usize = MINUTE_COUNT * MINUTE_TOTAL_BYTES;
pub const MINUTE_PACKET_TAG: u8 = 0x4d;
pub const MINUTE_PACKET_SUFFIX_BYTES: usize = 1 + 4 + MINUTE_BUCKET_BYTES;
const _: () = assert!(MINING_EPOCH_S == MINUTE_SECONDS * MINUTE_COUNT as u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinuteError {
    WrongEpoch,
    InvalidSlot,
    Overflow,
    AmountMismatch,
    InvalidCoveredThrough,
}

/// Exact original paid/refused totals within one minute; the common 300s
/// epoch need not be repeated in every bucket. No new economic calculation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinuteTotals {
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    pub amount: u128,
    pub commission: u128,
    pub paid_n: u32,
    pub refused_n: u32,
}
impl MinuteTotals {
    pub fn from_epoch(t: &EpochTotals) -> Self {
        Self {
            input: t.input,
            cached: t.cached,
            output: t.output,
            amount: t.amount,
            commission: t.commission,
            paid_n: t.paid_n,
            refused_n: t.refused_n,
        }
    }
    pub fn to_epoch(self, epoch: u32) -> EpochTotals {
        EpochTotals {
            epoch,
            input: self.input,
            cached: self.cached,
            output: self.output,
            amount: self.amount,
            commission: self.commission,
            paid_n: self.paid_n,
            refused_n: self.refused_n,
        }
    }
    pub fn is_empty(self) -> bool {
        self == Self::default()
    }
    pub fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            input: self.input.checked_add(other.input)?,
            cached: self.cached.checked_add(other.cached)?,
            output: self.output.checked_add(other.output)?,
            amount: self.amount.checked_add(other.amount)?,
            commission: self.commission.checked_add(other.commission)?,
            paid_n: self.paid_n.checked_add(other.paid_n)?,
            refused_n: self.refused_n.checked_add(other.refused_n)?,
        })
    }
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        Some(Self {
            input: self.input.checked_sub(other.input)?,
            cached: self.cached.checked_sub(other.cached)?,
            output: self.output.checked_sub(other.output)?,
            amount: self.amount.checked_sub(other.amount)?,
            commission: self.commission.checked_sub(other.commission)?,
            paid_n: self.paid_n.checked_sub(other.paid_n)?,
            refused_n: self.refused_n.checked_sub(other.refused_n)?,
        })
    }
}
impl Encode for MinuteTotals {
    fn encode(&self, out: &mut Vec<u8>) {
        self.input.encode(out);
        self.cached.encode(out);
        self.output.encode(out);
        self.amount.encode(out);
        self.commission.encode(out);
        self.paid_n.encode(out);
        self.refused_n.encode(out);
    }
}
impl Decode for MinuteTotals {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            input: r.get()?,
            cached: r.get()?,
            output: r.get()?,
            amount: r.get()?,
            commission: r.get()?,
            paid_n: r.get()?,
            refused_n: r.get()?,
        })
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinuteBuckets(pub [MinuteTotals; MINUTE_COUNT]);
impl MinuteBuckets {
    pub fn total(&self) -> Result<MinuteTotals, MinuteError> {
        self.0.iter().try_fold(MinuteTotals::default(), |sum, n| {
            sum.checked_add(*n).ok_or(MinuteError::Overflow)
        })
    }
    pub fn validate(&self, total: &EpochTotals) -> Result<(), MinuteError> {
        if self.total()? != MinuteTotals::from_epoch(total) {
            return Err(MinuteError::AmountMismatch);
        }
        Ok(())
    }
    /// Exact native settlement time and the existing invoice delta. Include
    /// actual refusal counters; validate all field sums before mutation.
    pub fn record(&mut self, epoch: u32, now: u64, delta: MinuteTotals) -> Result<(), MinuteError> {
        let start = u64::from(epoch) * MINING_EPOCH_S;
        let offset = now
            .checked_sub(start)
            .filter(|n| *n < MINING_EPOCH_S)
            .ok_or(MinuteError::WrongEpoch)?;
        let slot = (offset / MINUTE_SECONDS) as usize;
        self.total()?
            .checked_add(delta)
            .ok_or(MinuteError::Overflow)?;
        self.0[slot] = self.0[slot]
            .checked_add(delta)
            .ok_or(MinuteError::Overflow)?;
        Ok(())
    }
    /// Exact mining work omitted by a verdict mask. Refusal-only buckets
    /// carry no amount and do not count as lost mining portions.
    pub fn amount_and_portions(&self, mask: u8) -> Result<(u128, u64), MinuteError> {
        let mut amount = 0u128;
        let mut portions = 0u64;
        for (slot, &totals) in self.0.iter().enumerate() {
            if mask & (1u8 << slot) != 0 && totals.amount != 0 {
                amount = amount
                    .checked_add(totals.amount)
                    .ok_or(MinuteError::Overflow)?;
                portions += 1;
            }
        }
        Ok((amount, portions))
    }

    /// Original interval from native epoch and flush chain time. At exact
    /// start there is no nonempty certified interval; it remains Unknown.
    pub fn interval(
        epoch: u32,
        slot: usize,
        covered_through: u32,
    ) -> Result<Option<(u64, u64)>, MinuteError> {
        if slot >= MINUTE_COUNT {
            return Err(MinuteError::InvalidSlot);
        }
        let start = u64::from(epoch) * MINING_EPOCH_S + slot as u64 * MINUTE_SECONDS;
        let through = u64::from(covered_through);
        if through < start {
            return Err(MinuteError::InvalidCoveredThrough);
        }
        let end = (start + MINUTE_SECONDS).min(through);
        Ok((end > start).then_some((start, end)))
    }
    fn validate_through(&self, epoch: u32, covered_through: u32) -> Result<(), MinuteError> {
        for (slot, &totals) in self.0.iter().enumerate() {
            if !totals.is_empty() {
                Self::interval(epoch, slot, covered_through)?;
            }
        }
        Ok(())
    }
}
impl Encode for MinuteBuckets {
    fn encode(&self, out: &mut Vec<u8>) {
        for totals in self.0 {
            totals.encode(out)
        }
    }
}
impl Decode for MinuteBuckets {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut totals = [MinuteTotals::default(); MINUTE_COUNT];
        for value in &mut totals {
            *value = r.get()?;
        }
        let result = Self(totals);
        result.total().map_err(|_| DecodeError::Invalid)?;
        Ok(result)
    }
}

/// Both existing reports already bind the provider digest and same
/// unchanged EpochTotals. Only those reports get this optional envelope.
pub trait PaidReport {
    fn totals(&self) -> &EpochTotals;
    fn provider(&self) -> [u8; 32];
}
impl PaidReport for PaidArgs {
    fn totals(&self) -> &EpochTotals {
        &self.totals
    }
    fn provider(&self) -> [u8; 32] {
        self.provider_id
    }
}
impl PaidReport for BoostsPaidArgs {
    fn totals(&self) -> &EpochTotals {
        &self.totals
    }
    fn provider(&self) -> [u8; 32] {
        self.provider_id
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidMinutes<T> {
    pub report: T,
    /// Authenticated exclusive Stream coverage end. Later normal flush may
    /// exceed the aggregate end; terminal coverage includes the actual last
    /// settlement second (now+1), never an invented future second.
    pub covered_through: u32,
    pub minutes: MinuteBuckets,
}
#[derive(Clone, Debug, PartialEq, Eq)]
// Fixed 320-byte native state companion; avoid a new allocation/indirection
// on every ordinary authenticated paid report solely for enum layout.
#[allow(clippy::large_enum_variant)]
pub enum PaidPacket<T> {
    Legacy(T),
    Minutes(PaidMinutes<T>),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinuteSelection {
    /// Sum of only definitively eligible original minute amounts, for a
    /// SINGLE existing reward Tap row (no row when this amount is zero).
    pub totals: EpochTotals,
    pub accepted_mask: u8,
    pub denied_mask: u8,
    pub unknown_mask: u8,
}
impl<T: PaidReport> PaidMinutes<T> {
    pub fn new(
        report: T,
        covered_through: u32,
        minutes: MinuteBuckets,
    ) -> Result<Self, MinuteError> {
        let result = Self {
            report,
            covered_through,
            minutes,
        };
        result.validate()?;
        Ok(result)
    }
    pub fn validate(&self) -> Result<(), MinuteError> {
        self.minutes.validate(self.report.totals())?;
        self.minutes
            .validate_through(self.report.totals().epoch, self.covered_through)
    }
    /// No report may claim a coverage end beyond the exclusive upper
    /// bound of the receiver's actual settlement second.
    pub fn covered_at(&self, now: u64) -> bool {
        u64::from(self.covered_through) <= now.saturating_add(1)
    }

    /// A proof must already pass canonical native source and context checks
    /// (Root witness/frontier/revision/time) before being supplied here.
    /// Unknown/malformed/partial proof or wrong provider never credits a
    /// minute; zero-length ambiguous terminal minute is equally Unknown.
    /// A full interval must be contained in ONE original witness window,
    /// not spliced across removal/readmission even where timestamps touch.
    /// No paid code.from_time rule is added; existing Root code.from_epoch
    /// check remains independent. Commercial totals stay unchanged.
    /// Final binary admission event variant. The enclosing contract has
    /// authenticated the native ring/source and its actual event metadata.
    pub fn select_admission(
        &self,
        history: Option<&crate::provider_admission::AdmissionHistory>,
    ) -> Result<MinuteSelection, MinuteError> {
        let history = history.filter(|h| h.provider() == self.report.provider());
        self.select_with(|from, to| history.and_then(|h| h.covers_paid_interval(from, to).ok()))
    }

    fn select_with(
        &self,
        mut eligible: impl FnMut(u64, u64) -> Option<bool>,
    ) -> Result<MinuteSelection, MinuteError> {
        self.validate()?;
        let mut result = MinuteSelection::default();
        let mut accepted = MinuteTotals::default();
        for (slot, &totals) in self.minutes.0.iter().enumerate() {
            if totals.is_empty() {
                continue;
            }
            let bit = 1u8 << slot;
            let interval =
                MinuteBuckets::interval(self.report.totals().epoch, slot, self.covered_through)?;
            let verdict = interval.and_then(|(from, to)| eligible(from, to));
            match verdict {
                Some(true) => {
                    accepted = accepted.checked_add(totals).ok_or(MinuteError::Overflow)?;
                    result.accepted_mask |= bit;
                }
                Some(false) => result.denied_mask |= bit,
                None => result.unknown_mask |= bit,
            }
        }
        result.totals = accepted.to_epoch(self.report.totals().epoch);
        Ok(result)
    }
    fn decode_suffix(report: T, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        if r.remaining() != MINUTE_PACKET_SUFFIX_BYTES || r.get::<u8>()? != MINUTE_PACKET_TAG {
            return Err(DecodeError::Invalid);
        }
        let covered_through = r.get()?;
        let minutes = r.get()?;
        Self::new(report, covered_through, minutes).map_err(|_| DecodeError::Invalid)
    }
}
impl<T: Encode> Encode for PaidMinutes<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.report.encode(out);
        MINUTE_PACKET_TAG.encode(out);
        self.covered_through.encode(out);
        self.minutes.encode(out);
    }
}
impl<T: PaidReport + Decode> Decode for PaidMinutes<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let report = r.get()?;
        Self::decode_suffix(report, r)
    }
}
impl<T: Encode> Encode for PaidPacket<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Legacy(report) => report.encode(out),
            Self::Minutes(report) => report.encode(out),
        }
    }
}
impl<T: PaidReport + Decode> Decode for PaidPacket<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let report = r.get()?;
        if r.is_empty() {
            Ok(Self::Legacy(report))
        } else {
            PaidMinutes::decode_suffix(report, r).map(Self::Minutes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        provider_admission::{Admission, AdmissionHistory, ObservedAdmission},
        Address,
    };

    fn minute(amount: u128) -> MinuteTotals {
        if amount == 0 {
            return MinuteTotals::default();
        }
        MinuteTotals {
            input: amount as u64 * 2,
            cached: amount as u64,
            output: amount as u64 * 3,
            amount,
            commission: amount / 2,
            paid_n: 1,
            refused_n: 0,
        }
    }
    fn buckets(amounts: [u128; 5]) -> MinuteBuckets {
        MinuteBuckets(amounts.map(minute))
    }
    fn report(b: &MinuteBuckets) -> BoostsPaidArgs {
        BoostsPaidArgs {
            stream: Address::new([1; 32], [2; 32]),
            model_hash: [3; 32],
            wallet_key: [4; 32],
            totals: b.total().unwrap().to_epoch(1),
            provider_id: [7; 32],
        }
    }
    fn admission(revision: u64, time: u32, provider: [u8; 32]) -> ObservedAdmission {
        ObservedAdmission {
            admission: Admission {
                provider,
                revision,
                admitted: !revision.is_multiple_of(2),
            },
            time,
        }
    }
    fn stable(now: u64) -> AdmissionHistory {
        AdmissionHistory::new([7; 32], &[admission(1, 280, [7; 32])], now).unwrap()
    }

    #[test]
    fn native_minute_slots_exact_all_fields_and_state_size() {
        let mut b = MinuteBuckets::default();
        let mut expected = MinuteTotals::default();
        for (t, a) in [(300, 1), (359, 2), (360, 4), (420, 8), (480, 16), (599, 32)] {
            let delta = minute(a);
            b.record(1, t, delta).unwrap();
            expected = expected.checked_add(delta).unwrap();
        }
        let refusal = MinuteTotals {
            refused_n: 1,
            ..MinuteTotals::default()
        };
        b.record(1, 420, refusal).unwrap();
        expected = expected.checked_add(refusal).unwrap();
        assert_eq!(b.0.map(|t| t.amount), [3, 4, 8, 16, 32]);
        assert_eq!(b.total(), Ok(expected));
        assert_eq!(
            b.validate(&EpochTotals {
                input: expected.input + 1,
                ..expected.to_epoch(1)
            }),
            Err(MinuteError::AmountMismatch)
        );
        assert_eq!(b.validate(&expected.to_epoch(1)), Ok(()));
        assert_eq!(b.record(1, 299, minute(1)), Err(MinuteError::WrongEpoch));
        assert_eq!(b.record(1, 600, minute(1)), Err(MinuteError::WrongEpoch));
        assert_eq!(b.to_bytes().len(), MINUTE_BUCKET_BYTES);
        assert_eq!(MinuteBuckets::from_bytes(&b.to_bytes()), Ok(b));
        let max = MinuteTotals {
            amount: u128::MAX,
            ..MinuteTotals::default()
        };
        let mut almost = MinuteBuckets([
            max,
            MinuteTotals::default(),
            MinuteTotals::default(),
            MinuteTotals::default(),
            MinuteTotals::default(),
        ]);
        assert_eq!(almost.record(1, 360, minute(1)), Err(MinuteError::Overflow));
        assert_eq!(almost.0[0], max);
        assert!(almost.0[1].is_empty());
    }

    #[test]
    fn feature_envelope_and_legacy_prefix_exact() {
        let b = buckets([1, 0, 2, 0, 4]);
        let r = report(&b);
        let m = PaidMinutes::new(r.clone(), 600, b).unwrap();
        let body = m.to_body();
        let raw = r.to_bytes();
        assert_eq!(m.to_bytes().len(), raw.len() + MINUTE_PACKET_SUFFIX_BYTES);
        assert_eq!(&m.to_bytes()[..raw.len()], raw.as_slice());
        assert_eq!(
            PaidMinutes::<BoostsPaidArgs>::from_body(&body),
            Ok(m.clone())
        );
        assert_eq!(
            PaidPacket::<BoostsPaidArgs>::from_body(&body),
            Ok(PaidPacket::Minutes(m.clone()))
        );
        assert_eq!(
            PaidPacket::<BoostsPaidArgs>::from_body(&r.to_body()),
            Ok(PaidPacket::Legacy(r.clone()))
        );
        assert_eq!(PaidPacket::Legacy(r.clone()).to_body(), r.to_body());
        assert_eq!(BoostsPaidArgs::from_body(&body), Err(DecodeError::Trailing));
        assert_eq!(
            PaidMinutes::new(r.clone(), 550, b),
            Ok(PaidMinutes {
                report: r.clone(),
                covered_through: 550,
                minutes: b
            })
        );
        assert_eq!(
            PaidMinutes::new(r.clone(), 539, b),
            Err(MinuteError::InvalidCoveredThrough)
        );
        assert_eq!(
            PaidMinutes::new(r, 600, buckets([1, 0, 0, 0, 0])),
            Err(MinuteError::AmountMismatch)
        );
        let mut bad = m.to_bytes();
        bad[raw.len()] = 0;
        assert_eq!(
            PaidPacket::<BoostsPaidArgs>::from_bytes(&bad),
            Err(DecodeError::Invalid)
        );
    }

    #[test]
    fn stream_wallet_report_has_same_extension_and_unmodified_legacy_body() {
        let b = buckets([1, 0, 2, 0, 4]);
        let r = PaidArgs {
            model_hash: [3; 32],
            model_name: crate::ModelName::new(b"model").unwrap(),
            flags: 0,
            totals: report(&b).totals,
            provider_id: [7; 32],
        };
        let m = PaidMinutes::new(r.clone(), 600, b).unwrap();
        assert_eq!(
            m.to_bytes().len(),
            r.to_bytes().len() + MINUTE_PACKET_SUFFIX_BYTES
        );
        assert_eq!(
            PaidMinutes::<PaidArgs>::from_body(&m.to_body()),
            Ok(m.clone())
        );
        assert_eq!(
            PaidPacket::<PaidArgs>::from_body(&m.to_body()),
            Ok(PaidPacket::Minutes(m))
        );
        assert_eq!(
            PaidPacket::<PaidArgs>::from_body(&r.to_body()),
            Ok(PaidPacket::Legacy(r))
        );
    }

    #[test]
    fn terminal_partial_cap_zero_length_unknown_and_refusals() {
        let p = stable(450);
        let mut b = buckets([1, 2, 4, 0, 0]);
        b.0[2].refused_n = 3;
        let r = report(&b);
        let m = PaidMinutes::new(r.clone(), 450, b).unwrap();
        assert_eq!(MinuteBuckets::interval(1, 2, 450), Ok(Some((420, 450))));
        assert_eq!(m.select_admission(Some(&p)).unwrap().totals, r.totals);
        let zero = PaidMinutes::new(r.clone(), 420, b).unwrap();
        assert_eq!(MinuteBuckets::interval(1, 2, 420), Ok(None));
        let z = zero.select_admission(Some(&p)).unwrap();
        assert_eq!(z.totals.amount, 3);
        assert_eq!(z.totals.refused_n, 0);
        assert_eq!((z.accepted_mask, z.denied_mask, z.unknown_mask), (3, 0, 4));
        let partial = AdmissionHistory::new([7; 32], &[admission(3, 330, [7; 32])], 450).unwrap();
        let selected = m.select_admission(Some(&partial)).unwrap();
        assert_eq!(
            (
                selected.totals.amount,
                selected.accepted_mask,
                selected.unknown_mask
            ),
            (6, 6, 1)
        );
        assert_eq!(selected.totals.refused_n, 3);
        let wrong = AdmissionHistory::new([8; 32], &[admission(1, 280, [8; 32])], 450).unwrap();
        assert_eq!(m.select_admission(Some(&wrong)).unwrap().unknown_mask, 7);
    }

    #[test]
    fn paid_exclusive_end_includes_the_receivers_actual_second() {
        let mut b = buckets([1, 2, 4, 0, 0]);
        b.0[1] = MinuteTotals {
            refused_n: 2,
            ..MinuteTotals::default()
        };
        let report = report(&b);
        let m = PaidMinutes::new(report.clone(), 421, b).unwrap();
        assert!(m.covered_at(420));
        assert!(!m.covered_at(419));
        assert_eq!(
            m.select_admission(Some(&stable(420))).unwrap().totals,
            report.totals
        );
        let removal = AdmissionHistory::new(
            [7; 32],
            &[admission(1, 280, [7; 32]), admission(2, 420, [7; 32])],
            420,
        )
        .unwrap();
        let selection = m.select_admission(Some(&removal)).unwrap();
        assert_eq!(selection.totals.amount, 1);
        assert_eq!(selection.totals.refused_n, 2);
        assert_eq!(selection.denied_mask, 4);
        assert_eq!(b.amount_and_portions(selection.denied_mask), Ok((4, 1)));
        assert_eq!(b.amount_and_portions(2), Ok((0, 0)));
        assert_eq!(b.amount_and_portions(31), Ok((5, 2)));
    }

    #[test]
    fn accepted_sum_remains_one_original_portion_and_event_exact() {
        let mut b = buckets([1, 1, 0, 0, 0]);
        b.0[2].refused_n = 5; // accepted refusal-only minute is part of same row
        let m = PaidMinutes::new(report(&b), 600, b).unwrap();
        let p = stable(600);
        let selected = m.select_admission(Some(&p)).unwrap().totals;
        assert_eq!(selected.amount, 2);
        assert_eq!(selected.paid_n, 2);
        assert_eq!(selected.refused_n, 5);
        // Illustrative one-row floor: never round per minute.
        assert_eq!(selected.amount * 2 / 3, 1);
        assert_eq!(
            m.minutes.0.iter().map(|t| t.amount * 2 / 3).sum::<u128>(),
            0
        );
    }
    #[test]
    fn binary_admission_selection_keeps_one_row_and_exact_stats() {
        let b = buckets([1, 2, 4, 8, 16]);
        let m = PaidMinutes::new(report(&b), 600, b).unwrap();
        let event = |revision: u64, time: u32| ObservedAdmission {
            admission: Admission {
                provider: [7; 32],
                revision,
                admitted: !revision.is_multiple_of(2),
            },
            time,
        };
        let events = [
            event(1, 280),
            event(2, 390),
            event(3, 390),
            event(4, 500),
            event(5, 510),
        ];
        let h = AdmissionHistory::new([7; 32], &events, 600).unwrap();
        let result = m.select_admission(Some(&h)).unwrap();
        assert_eq!(
            result.totals,
            b.0[0]
                .checked_add(b.0[2])
                .unwrap()
                .checked_add(b.0[4])
                .unwrap()
                .to_epoch(1)
        );
        assert_eq!(
            (
                result.accepted_mask,
                result.denied_mask,
                result.unknown_mask
            ),
            (0b10101, 0b01010, 0)
        );
        let dropped = [event(3, 390), event(4, 500), event(5, 510)];
        let h = AdmissionHistory::new([7; 32], &dropped, 600).unwrap();
        let result = m.select_admission(Some(&h)).unwrap();
        assert_eq!(
            (
                result.accepted_mask,
                result.denied_mask,
                result.unknown_mask
            ),
            (0b10100, 0b01000, 0b00011)
        );
        assert_eq!(m.select_admission(None).unwrap().unknown_mask, 31);
    }
}

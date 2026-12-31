//! Binary provider admission history, local pure event consumer.
//!
//! The canonical provider emits only actual status flips, with an ordinal
//! starting at one (admitted). Native authenticated event metadata supplies
//! the actual transition time; neither a report payload nor an inferred
//! epoch/clock conversion can establish that time. The consumer must verify
//! canonical full account source, class/topic and current native read.
//!
//! The last at most five transitions suffice only for intervals wholly in
//! their known history. No arbitrary TTL applies to a stable latest status.
//! When older transitions have been dropped, do not infer anything before
//! the earliest retained timestamp. No-op governance decisions emit no
//! admission event and do not increment its transition ordinal.

use crate::{Decode, DecodeError, Encode, IdleCredit, Reader};
use alloc::vec::Vec;

pub const EVENT_NAME: &str = "tee.provider.admission";
pub const EVENT_CLASS: u64 = 0x9e388d5f7a8de051;
pub const FIELD_NAME: &str = "admission";
pub const MAX_EVENTS: usize = 5;

/// Canonical provider eligibility package ID, derived from the normal artifact.
pub const PROVIDER_ELIGIBILITY_PACKAGE: [u8; 32] =
    crate::k1::hex32("0f48c79fc3e0850aa9c97cb6fde5de254bbee286cf9de65210227b197e6bb706");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    pub provider: [u8; 32],
    /// Actual status-transition ordinal, not the ordered Root proposal
    /// sequence (which can advance on accepted no-op decisions).
    pub revision: u64,
    pub admitted: bool,
}
impl Admission {
    pub const LEN: usize = 41;
    fn valid(self) -> bool {
        self.revision != 0 && self.admitted == !self.revision.is_multiple_of(2)
    }
}
impl Encode for Admission {
    fn encode(&self, out: &mut Vec<u8>) {
        self.provider.encode(out);
        self.revision.encode(out);
        self.admitted.encode(out);
    }
}
impl Decode for Admission {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let a = Self {
            provider: r.get()?,
            revision: r.get()?,
            admitted: r.get()?,
        };
        a.valid().then_some(a).ok_or(DecodeError::Invalid)
    }
}

/// Native event metadata time is separate from the event payload. The
/// caller must authenticate source, read ordering and this timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedAdmission {
    pub admission: Admission,
    pub time: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    MissingHistory,
    Malformed,
    WrongProvider,
    FutureObservation,
    InsufficientHistory,
    InvalidInterval,
}

/// Own only a bounded copy of the native latest event ring, so the parser
/// can return it after dropping native read metadata. Never sort by caller
/// fields: exact sequence is checked in the native chronological order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionHistory {
    provider: [u8; 32],
    events: [ObservedAdmission; MAX_EVENTS],
    count: usize,
    now: u64,
}
impl AdmissionHistory {
    pub fn new(
        provider: [u8; 32],
        events: &[ObservedAdmission],
        now: u64,
    ) -> Result<Self, AdmissionError> {
        if events.is_empty() {
            return Err(AdmissionError::MissingHistory);
        }
        if events.len() > MAX_EVENTS {
            return Err(AdmissionError::Malformed);
        }
        for e in events {
            if e.admission.provider != provider {
                return Err(AdmissionError::WrongProvider);
            }
            if !e.admission.valid() {
                return Err(AdmissionError::Malformed);
            }
            if u64::from(e.time) > now {
                return Err(AdmissionError::FutureObservation);
            }
        }
        for pair in events.windows(2) {
            let [old, new] = pair else { unreachable!() };
            if old.admission.revision.checked_add(1) != Some(new.admission.revision)
                || old.admission.admitted == new.admission.admitted
                || old.time > new.time
            {
                return Err(AdmissionError::Malformed);
            }
        }
        let mut stored = [events[0]; MAX_EVENTS];
        stored[..events.len()].copy_from_slice(events);
        Ok(Self {
            provider,
            events: stored,
            count: events.len(),
            now,
        })
    }
    fn events(&self) -> &[ObservedAdmission] {
        &self.events[..self.count]
    }
    pub fn provider(&self) -> [u8; 32] {
        self.provider
    }
    pub fn latest_admitted(&self) -> bool {
        self.events()
            .last()
            .expect("nonempty validated native ring")
            .admission
            .admitted
    }
    pub fn latest_revision(&self) -> u64 {
        self.events()
            .last()
            .expect("nonempty validated native ring")
            .admission
            .revision
    }

    /// The first actual admission establishes prior denial. A ring beginning
    /// later than ordinal1 establishes only the retained suffix, regardless
    /// of its first status. The caller supplies the bounded exclusive end:
    /// actual now for idle, actual now+1 for a paid report's discrete second.
    fn known_range(&self, from: u64, to: u64, horizon: u64) -> Result<(), AdmissionError> {
        if from >= to {
            return Err(AdmissionError::InvalidInterval);
        }
        if to > horizon {
            return Err(AdmissionError::InsufficientHistory);
        }
        let earliest = &self.events[0];
        if earliest.admission.revision > 1 && from < u64::from(earliest.time) {
            return Err(AdmissionError::InsufficientHistory);
        }
        Ok(())
    }
    /// Exact positive windows in original native transition order. A remove
    /// and re-admit at the same timestamp are separate windows, not merged.
    fn windows(&self, horizon: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.events().iter().enumerate().filter_map(move |(i, e)| {
            if !e.admission.admitted {
                return None;
            }
            let start = u64::from(e.time);
            let end = self
                .events()
                .get(i + 1)
                .map_or(horizon, |next| u64::from(next.time));
            (start < end).then_some((start, end))
        })
    }

    /// One original positive admission window must contain the whole
    /// nonempty interval. Crossing a remove/re-admit is not eligible even
    /// if both native timestamps happen to be equal.
    pub fn covers_interval(&self, from: u64, to: u64) -> Result<bool, AdmissionError> {
        self.covers_with_horizon(from, to, self.now)
    }

    /// A Stream's terminal paid interval includes its actual settlement
    /// second; its exclusive upper bound may be now+1. Native observation
    /// validation still ends at actual now and every actual removal boundary
    /// is exact. Idle and other historical callers keep the original horizon.
    pub fn covers_paid_interval(&self, from: u64, to: u64) -> Result<bool, AdmissionError> {
        self.covers_with_horizon(from, to, self.now.saturating_add(1))
    }

    fn covers_with_horizon(
        &self,
        from: u64,
        to: u64,
        horizon: u64,
    ) -> Result<bool, AdmissionError> {
        self.known_range(from, to, horizon)?;
        Ok(self
            .windows(horizon)
            .any(|(start, end)| start <= from && to <= end))
    }

    /// Old first-positive idle clipping with separately authenticated code
    /// from_time. The caller applies its existing global credited_through
    /// and current-time clamp AFTER selecting this first clip. Do not select
    /// a later window simply because this one is below the watermark.
    pub fn clip(
        &self,
        from: u64,
        to: u64,
        code_from_time: u32,
    ) -> Result<Option<IdleCredit>, AdmissionError> {
        self.known_range(from, to, self.now)?;
        Ok(self.windows(self.now).find_map(|(start, end)| {
            let earned_from = from.max(start).max(u64::from(code_from_time));
            let earned_to = to.min(end);
            (earned_from < earned_to).then_some(IdleCredit {
                earned_from,
                earned_to,
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn e(revision: u64, time: u32) -> ObservedAdmission {
        ObservedAdmission {
            admission: Admission {
                provider: [7; 32],
                revision,
                admitted: !revision.is_multiple_of(2),
            },
            time,
        }
    }
    fn clip(from: u64, to: u64) -> IdleCredit {
        IdleCredit {
            earned_from: from,
            earned_to: to,
        }
    }

    #[test]
    fn canonical_payload_fixed_and_noop_ordinals_cannot_masquerade_as_flip() {
        assert_eq!(
            EVENT_CLASS,
            u64::from_le_bytes(
                crate::blake3::hash(EVENT_NAME.as_bytes())[..8]
                    .try_into()
                    .unwrap()
            )
        );
        let a = e(1, 100).admission;
        assert_eq!(a.to_bytes().len(), Admission::LEN);
        assert_eq!(Admission::from_bytes(&a.to_bytes()), Ok(a));
        assert_eq!(
            Admission::from_bytes(&Admission { revision: 0, ..a }.to_bytes()),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            Admission::from_bytes(
                &Admission {
                    admitted: false,
                    ..a
                }
                .to_bytes()
            ),
            Err(DecodeError::Invalid)
        );
        let mut bad = a.to_bytes();
        bad[40] = 2;
        assert_eq!(Admission::from_bytes(&bad), Err(DecodeError::Invalid));
        let mut trailing = a.to_bytes();
        trailing.push(0);
        assert_eq!(Admission::from_bytes(&trailing), Err(DecodeError::Trailing));
    }

    #[test]
    fn month_old_admitted_and_denied_indefinite_no_ttl() {
        let now = 100 + 31 * 86400;
        let admitted = [e(1, 100)];
        let h = AdmissionHistory::new([7; 32], &admitted, now).unwrap();
        assert!(h.latest_admitted());
        assert_eq!(h.latest_revision(), 1);
        assert_eq!(h.covers_interval(now - 60, now), Ok(true));
        assert_eq!(h.clip(now - 60, now, 0), Ok(Some(clip(now - 60, now))));
        assert_eq!(h.covers_interval(50, 90), Ok(false));
        assert_eq!(h.covers_interval(60, 120), Ok(false));
        assert_eq!(h.clip(60, 120, 0), Ok(Some(clip(100, 120))));
        assert_eq!(
            h.covers_interval(now, now + 1),
            Err(AdmissionError::InsufficientHistory)
        );
        assert_eq!(h.covers_paid_interval(now, now + 1), Ok(true));
        assert_eq!(
            h.covers_paid_interval(now, now + 2),
            Err(AdmissionError::InsufficientHistory)
        );
        let denied = [e(1, 100), e(2, 200)];
        let h = AdmissionHistory::new([7; 32], &denied, now).unwrap();
        assert!(!h.latest_admitted());
        assert_eq!(h.covers_interval(now - 60, now), Ok(false));
        assert_eq!(h.clip(now - 60, now, 0), Ok(None));
    }

    #[test]
    fn paid_includes_actual_last_second_without_extending_idle_or_transitions() {
        let now = 360;
        let admitted = [e(1, 100)];
        let h = AdmissionHistory::new([7; 32], &admitted, now).unwrap();
        assert_eq!(h.covers_paid_interval(300, now + 1), Ok(true));
        assert_eq!(
            h.clip(300, now + 1, 0),
            Err(AdmissionError::InsufficientHistory)
        );
        assert_eq!(h.clip(300, now, 0), Ok(Some(clip(300, now))));
        let removed = [e(1, 100), e(2, now as u32)];
        let h = AdmissionHistory::new([7; 32], &removed, now).unwrap();
        assert_eq!(h.covers_paid_interval(300, now), Ok(true));
        assert_eq!(h.covers_paid_interval(300, now + 1), Ok(false));
        assert_eq!(h.covers_paid_interval(now, now + 1), Ok(false));
        let readmitted = [e(1, 100), e(2, now as u32), e(3, now as u32)];
        let h = AdmissionHistory::new([7; 32], &readmitted, now).unwrap();
        assert_eq!(h.covers_paid_interval(300, now + 1), Ok(false));
        assert_eq!(h.covers_paid_interval(now, now + 1), Ok(true));
        assert_eq!(
            AdmissionHistory::new([7; 32], &[e(1, now as u32 + 1)], now),
            Err(AdmissionError::FutureObservation)
        );
    }

    #[test]
    fn removal_readmission_same_time_not_a_single_paid_window() {
        let events = [e(1, 100), e(2, 180), e(3, 180), e(4, 240), e(5, 300)];
        let h = AdmissionHistory::new([7; 32], &events, 360).unwrap();
        assert_eq!(h.covers_interval(120, 180), Ok(true));
        assert_eq!(h.covers_interval(180, 240), Ok(true));
        assert_eq!(h.covers_interval(150, 210), Ok(false));
        assert_eq!(h.covers_interval(240, 300), Ok(false));
        assert_eq!(h.covers_interval(300, 360), Ok(true));
        assert_eq!(h.clip(120, 360, 0), Ok(Some(clip(120, 180))));
        assert_eq!(h.clip(120, 360, 200), Ok(Some(clip(200, 240))));
        // The global watermark220 would make the first clip uncreditable;
        // oldest selection remains that same first clip, not the later one.
        let first = h.clip(120, 360, 0).unwrap().unwrap();
        assert_eq!(
            first.earned_to.saturating_sub(first.earned_from.max(220)),
            0
        );
    }

    #[test]
    fn dropped_history_is_unknown_even_if_earliest_status_appears_negative() {
        let events = [e(4, 200), e(5, 250), e(6, 300), e(7, 350), e(8, 400)];
        let h = AdmissionHistory::new([7; 32], &events, 500).unwrap();
        assert_eq!(
            h.covers_interval(199, 230),
            Err(AdmissionError::InsufficientHistory)
        );
        assert_eq!(
            h.clip(199, 500, 450),
            Err(AdmissionError::InsufficientHistory)
        );
        assert_eq!(h.covers_interval(200, 250), Ok(false));
        assert_eq!(h.covers_interval(250, 300), Ok(true));
        assert_eq!(h.clip(200, 500, 0), Ok(Some(clip(250, 300))));
        assert_eq!(h.covers_interval(400, 500), Ok(false));
        let events = [e(3, 180)];
        let h = AdmissionHistory::new([7; 32], &events, 500).unwrap();
        assert_eq!(
            h.covers_interval(179, 200),
            Err(AdmissionError::InsufficientHistory)
        );
        assert_eq!(h.covers_interval(180, 500), Ok(true));
    }

    #[test]
    fn gaps_wrong_provider_future_or_nonchronological_are_insufficient() {
        assert_eq!(
            AdmissionHistory::new([7; 32], &[], 500),
            Err(AdmissionError::MissingHistory)
        );
        assert_eq!(
            AdmissionHistory::new([7; 32], &[e(1, 100), e(3, 200)], 500),
            Err(AdmissionError::Malformed)
        );
        assert_eq!(
            AdmissionHistory::new([7; 32], &[e(1, 100), e(2, 99)], 500),
            Err(AdmissionError::Malformed)
        );
        assert_eq!(
            AdmissionHistory::new([7; 32], &[e(1, 501)], 500),
            Err(AdmissionError::FutureObservation)
        );
        assert_eq!(
            AdmissionHistory::new([8; 32], &[e(1, 100)], 500),
            Err(AdmissionError::WrongProvider)
        );
        assert_eq!(
            AdmissionHistory::new([7; 32], &[e(1, 100), e(1, 100)], 500),
            Err(AdmissionError::Malformed)
        );
        assert_eq!(
            AdmissionHistory::new(
                [7; 32],
                &[
                    e(1, 100),
                    e(2, 100),
                    e(3, 100),
                    e(4, 100),
                    e(5, 100),
                    e(6, 100)
                ],
                500
            ),
            Err(AdmissionError::Malformed)
        );
    }
}

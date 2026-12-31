//! Independent chronological oracle for the bounded provider ring. Uses
//! per-second status and transition ordinal, not the production window code.
use tee_market_api::{
    provider_admission::{Admission, AdmissionError, AdmissionHistory, ObservedAdmission},
    provider_minutes::{MinuteBuckets, MinuteError, MinuteTotals, PaidMinutes, PaidPacket},
    Address, BoostsPaidArgs, Decode, Encode, EpochTotals, IdleCredit,
};

const PROVIDER: [u8; 32] = [7; 32];
const NOW: u64 = 650;

fn history(seed: u64) -> Vec<ObservedAdmission> {
    let mut x = seed.wrapping_add(1);
    let mut rand = || {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        x >> 32
    };
    let edge = [
        280, 299, 300, 301, 359, 360, 361, 419, 420, 421, 479, 480, 481, 539, 540, 541, 599, 600,
        601,
    ];
    let n = 1 + (rand() % 9) as usize;
    let mut stamps: Vec<_> = (0..n)
        .map(|_| edge[(rand() as usize) % edge.len()])
        .collect();
    stamps.sort_unstable();
    stamps
        .into_iter()
        .enumerate()
        .map(|(i, time)| ObservedAdmission {
            admission: Admission {
                provider: PROVIDER,
                revision: i as u64 + 1,
                admitted: i % 2 == 0,
            },
            time,
        })
        .collect()
}

fn ordinal(events: &[ObservedAdmission], t: u64) -> u64 {
    events.iter().filter(|e| u64::from(e.time) <= t).count() as u64
}

fn interval_known(
    events: &[ObservedAdmission],
    from: u64,
    to: u64,
    now: u64,
) -> Result<(), AdmissionError> {
    if from >= to {
        return Err(AdmissionError::InvalidInterval);
    }
    let earliest = &events[events.len().saturating_sub(5)];
    if to > now || (events.len() > 5 && from < u64::from(earliest.time)) {
        return Err(AdmissionError::InsufficientHistory);
    }
    Ok(())
}

fn covers(
    events: &[ObservedAdmission],
    from: u64,
    to: u64,
    now: u64,
) -> Result<bool, AdmissionError> {
    interval_known(events, from, to, now)?;
    let admitted = ordinal(events, from);
    // Same-time remove/readmit changes the ordinal even though no whole
    // second of denial was visible; it is NOT one original positive span.
    Ok(admitted % 2 == 1 && (from..to).all(|t| ordinal(events, t) == admitted))
}

fn idle(
    events: &[ObservedAdmission],
    from: u64,
    to: u64,
    cutoff: u32,
    now: u64,
) -> Result<Option<IdleCredit>, AdmissionError> {
    interval_known(events, from, to, now)?;
    let Some(first) = (from.max(u64::from(cutoff))..to).find(|t| ordinal(events, *t) % 2 == 1)
    else {
        return Ok(None);
    };
    let admitted = ordinal(events, first);
    let end = (first + 1..to)
        .find(|t| ordinal(events, *t) != admitted)
        .unwrap_or(to);
    Ok(Some(IdleCredit {
        earned_from: first,
        earned_to: end,
    }))
}

#[test]
fn chronological_ring_and_idle_match_independent_second_oracle() {
    let endpoints = [
        299, 300, 301, 359, 360, 361, 420, 480, 540, 599, 600, 650, 651,
    ];
    let mut compared = 0;
    for seed in 0..384 {
        let events = history(seed);
        let ring = &events[events.len().saturating_sub(5)..];
        let h = AdmissionHistory::new(PROVIDER, ring, NOW).unwrap();
        assert_eq!(h.latest_revision(), events.len() as u64);
        assert_eq!(h.latest_admitted(), events.len() % 2 == 1);
        for (i, &from) in endpoints.iter().enumerate() {
            for &to in &endpoints[i..] {
                assert_eq!(
                    h.covers_interval(from, to),
                    covers(&events, from, to, NOW),
                    "seed={seed}, {from}..{to}: {ring:?}"
                );
                assert_eq!(
                    h.covers_paid_interval(from, to),
                    covers(&events, from, to, NOW + 1),
                    "paid seed={seed}, {from}..{to}: {ring:?}"
                );
                for cutoff in [0, 300, 360, 420, 540, 651] {
                    assert_eq!(
                        h.clip(from, to, cutoff),
                        idle(&events, from, to, cutoff, NOW),
                        "seed={seed}, {from}..{to}, cutoff={cutoff}: {ring:?}"
                    );
                }
                compared += 1;
            }
        }
        assert_eq!(h.clip(700, 600, 0), Err(AdmissionError::InvalidInterval));
    }
    assert_eq!(compared, 34_944);
}

fn total(b: &MinuteBuckets, mask: u8) -> EpochTotals {
    let mut t = EpochTotals {
        epoch: 1,
        ..EpochTotals::default()
    };
    for (i, v) in b.0.iter().enumerate() {
        if mask & (1 << i) == 0 {
            continue;
        }
        t.input += v.input;
        t.cached += v.cached;
        t.output += v.output;
        t.amount += v.amount;
        t.commission += v.commission;
        t.paid_n += v.paid_n;
        t.refused_n += v.refused_n;
    }
    t
}
fn report(b: &MinuteBuckets) -> BoostsPaidArgs {
    BoostsPaidArgs {
        stream: Address::new([1; 32], [2; 32]),
        model_hash: [3; 32],
        wallet_key: [4; 32],
        totals: total(b, 31),
        provider_id: PROVIDER,
    }
}

#[test]
fn every_minute_subset_and_terminal_boundary_preserves_exact_selected_counters() {
    let ends = [
        300, 301, 359, 360, 361, 419, 420, 421, 479, 480, 481, 539, 540, 541, 599, 600, 650,
    ];
    let mut compared = 0;
    for seed in 0..256 {
        let events = history(seed);
        let ring = &events[events.len().saturating_sub(5)..];
        let h = AdmissionHistory::new(PROVIDER, ring, NOW).unwrap();
        let covered = ends[seed as usize % ends.len()];
        for occupancy in 0..32u8 {
            let b = MinuteBuckets(core::array::from_fn(|i| {
                let start = 300 + 60 * i as u32;
                if occupancy & (1 << i) == 0 || covered < start {
                    return MinuteTotals::default();
                }
                if (seed as usize + i).is_multiple_of(4) {
                    return MinuteTotals {
                        refused_n: i as u32 + 1,
                        ..MinuteTotals::default()
                    };
                }
                MinuteTotals {
                    input: (i + 2) as u64 * 100,
                    cached: i as u64,
                    output: (i + 3) as u64,
                    amount: 1u128 << i,
                    commission: i as u128,
                    paid_n: i as u32 + 1,
                    refused_n: (seed % 3) as u32,
                }
            }));
            let packet = PaidMinutes::new(report(&b), covered, b).unwrap();
            let mut accept = 0;
            let mut deny = 0;
            let mut unknown = 0;
            for (i, v) in b.0.iter().enumerate() {
                if v.is_empty() {
                    continue;
                }
                let start = 300 + 60 * i as u64;
                let end = (start + 60).min(u64::from(covered));
                match (start < end)
                    .then(|| covers(&events, start, end, NOW))
                    .transpose()
                {
                    Ok(Some(true)) => accept |= 1 << i,
                    Ok(Some(false)) => deny |= 1 << i,
                    _ => unknown |= 1 << i,
                }
            }
            let selected = packet.select_admission(Some(&h)).unwrap();
            assert_eq!(
                (
                    selected.accepted_mask,
                    selected.denied_mask,
                    selected.unknown_mask
                ),
                (accept, deny, unknown),
                "seed={seed}, occupancy={occupancy}, end={covered}"
            );
            assert_eq!(selected.totals, total(&b, accept));
            assert_eq!(packet.report.totals, total(&b, 31));
            assert_eq!(packet.select_admission(None).unwrap().totals, total(&b, 0));
            if occupancy == 31 {
                assert_eq!(
                    PaidMinutes::<BoostsPaidArgs>::from_body(&packet.to_body()).unwrap(),
                    packet
                );
            }
            compared += 1;
        }
    }
    assert_eq!(compared, 8192);
}

#[test]
fn each_counter_overflow_and_aggregate_mismatch_refuses_without_mutation() {
    macro_rules! counter {
        ($field:ident,$max:expr) => {{
            let mut big = MinuteTotals::default();
            big.$field = $max;
            let mut delta = MinuteTotals::default();
            delta.$field = 1;
            let original = MinuteBuckets([
                big,
                MinuteTotals::default(),
                MinuteTotals::default(),
                MinuteTotals::default(),
                MinuteTotals::default(),
            ]);
            for time in [300, 360, 599] {
                let mut b = original;
                assert_eq!(b.record(1, time, delta), Err(MinuteError::Overflow));
                assert_eq!(b, original);
            }
            let b = MinuteBuckets([
                delta,
                MinuteTotals::default(),
                MinuteTotals::default(),
                MinuteTotals::default(),
                MinuteTotals::default(),
            ]);
            let mut wrong = total(&b, 31);
            wrong.$field = 0;
            assert_eq!(b.validate(&wrong), Err(MinuteError::AmountMismatch));
        }};
    }
    counter!(input, u64::MAX);
    counter!(cached, u64::MAX);
    counter!(output, u64::MAX);
    counter!(amount, u128::MAX);
    counter!(commission, u128::MAX);
    counter!(paid_n, u32::MAX);
    counter!(refused_n, u32::MAX);
}

#[test]
fn no_partial_minute_suffix_is_accepted_as_legacy_and_no_clock_ttl() {
    let b = MinuteBuckets(
        [MinuteTotals {
            amount: 1,
            paid_n: 1,
            ..MinuteTotals::default()
        }; 5],
    );
    let r = report(&b);
    let packet = PaidMinutes::new(r.clone(), 600, b).unwrap();
    let raw = packet.to_bytes();
    let prefix = r.to_bytes();
    assert_eq!(
        PaidPacket::<BoostsPaidArgs>::from_bytes(&prefix),
        Ok(PaidPacket::Legacy(r))
    );
    for n in prefix.len() + 1..raw.len() {
        assert!(
            PaidPacket::<BoostsPaidArgs>::from_bytes(&raw[..n]).is_err(),
            "partial suffix length {}",
            n - prefix.len()
        );
    }
    let mut extra = raw;
    extra.push(0);
    assert!(PaidPacket::<BoostsPaidArgs>::from_bytes(&extra).is_err());
    // Actual native timestamp domain ends at u32::MAX; old latest state
    // remains valid even years later with no governance messages.
    let events = [ObservedAdmission {
        admission: Admission {
            provider: PROVIDER,
            revision: 1,
            admitted: true,
        },
        time: 1,
    }];
    let h = AdmissionHistory::new(PROVIDER, &events, u64::from(u32::MAX)).unwrap();
    let end = u64::from(u32::MAX);
    assert_eq!(h.covers_interval(end - 60, end), Ok(true));
    assert_eq!(
        h.clip(end - 60, end, 0),
        Ok(Some(IdleCredit {
            earned_from: end - 60,
            earned_to: end
        }))
    );
    assert_eq!(
        h.covers_interval(end, end + 1),
        Err(AdmissionError::InsufficientHistory)
    );
}

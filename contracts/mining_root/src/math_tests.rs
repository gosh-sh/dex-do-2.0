use super::{coefficients, math, math_oracle as oracle, share, tap_vector, CachedShare};
use tee_market_api::{MAMABOARD_LEVELS, MAMABOARD_VECTOR_SIZE};

const P64: u128 = 1 << 64;

/// The root's claim path for one portion: the epoch denominator (refused on
/// overflow) and `share`; `None` is the root's `full` refusal.
fn root(
    rpc: u128,
    tap: u128,
    levels: &[i64; 200],
    taps: &[u64; MAMABOARD_LEVELS],
    level: u8,
) -> Option<u128> {
    let b = coefficients(levels);
    let d = math::denominator(&b, &tap_vector(taps))?;
    let expected = share(rpc, tap, &b, level, d);
    let mut cached = CachedShare::new();
    assert_eq!(cached.compute(rpc, tap, &b, level, d), expected);
    assert_eq!(cached.compute(rpc, tap, &b, level, d), expected);
    expected
}

fn reference(
    rpc: u128,
    tap: u128,
    levels: &[i64; 200],
    taps: &[u64; MAMABOARD_LEVELS],
    level: u8,
) -> Option<u128> {
    let counts: Vec<u64> = levels.iter().map(|&c| c.max(0) as u64).collect();
    oracle::calc_miner_reward(rpc, tap, &tap_vector(taps), &counts, level.into())
}

fn level_patterns() -> Vec<[i64; 200]> {
    let mut v = vec![[0; 200], [1; 200]];
    let mut one = [0; 200];
    one[0] = 1;
    v.push(one);
    let mut spread = [0; 200];
    for (i, c) in spread.iter_mut().enumerate().take(MAMABOARD_LEVELS) {
        *c = ((i * 31 + 7) % 17) as i64;
    }
    v.push(spread);
    let mut top = [0; 200];
    top[MAMABOARD_LEVELS - 1] = 5;
    top[0] = 1_000_000;
    v.push(top);
    v
}

fn tap_patterns() -> Vec<[u64; MAMABOARD_LEVELS]> {
    let mut v = vec![
        [0; MAMABOARD_LEVELS],
        [1; MAMABOARD_LEVELS],
        [u64::MAX; MAMABOARD_LEVELS],
    ];
    let mut single = [0; MAMABOARD_LEVELS];
    single[0] = 1;
    v.push(single);
    let mut big = [0; MAMABOARD_LEVELS];
    big[0] = u64::MAX;
    big[MAMABOARD_LEVELS - 1] = u64::MAX;
    v.push(big);
    let mut mixed = [0; MAMABOARD_LEVELS];
    for (i, t) in mixed.iter_mut().enumerate() {
        *t = (i as u64 * 11 + 3) % 101;
    }
    v.push(mixed);
    let mut near = [0; MAMABOARD_LEVELS];
    near[1] = 1 << 40;
    near[2] = u64::MAX - 1;
    v.push(near);
    v
}

fn edge_u128() -> Vec<u128> {
    let mut v = vec![
        0,
        1,
        2,
        330,
        330_000,
        1 << 32,
        1 << 63,
        u128::MAX,
        u128::MAX - 1,
    ];
    for k in [1u128, 2, 330, 1 << 20] {
        v.extend([P64 - k, P64 + k]);
    }
    v.extend([P64, 2 * P64 + 5, 330 * 1_000_000_000_000, (1 << 100) + 7]);
    v
}

#[test]
fn coefficients_and_every_portion_match_frozen_tvm_arithmetic() {
    for seed in 0..64u64 {
        let counts: Vec<_> = (0..200).map(|i| (i * 31 + seed * 97) % 17).collect();
        let um = math::to_umbnlst(&counts);
        assert_eq!(um, oracle::to_umbnlst(&counts));
        let b = math::build_bclst(&um);
        assert_eq!(b, oracle::build_bclst(&oracle::to_umbnlst(&counts)));
        let taps: Vec<u64> = (0..200).map(|i| (i * 11 + seed * 17) % 101).collect();
        let d = math::denominator(&b, &taps).unwrap();
        for level in 0..MAMABOARD_LEVELS {
            for tap in [1, 2, 17, taps[level]] {
                let expected = oracle::compute_rmv(330_000, tap.into(), &b, level as u64, &taps);
                assert_eq!(
                    math::compute_rmv(330_000, tap.into(), &b, level as u64, &taps),
                    Some(expected)
                );
                assert_eq!(
                    share(330_000, tap.into(), &b, level as u8, d),
                    Some(expected as u128)
                );
            }
        }
    }
    for counts in [vec![0; 200], vec![1; 200], vec![u64::MAX; 200]] {
        assert_eq!(
            math::build_bclst(&math::to_umbnlst(&counts)),
            oracle::build_bclst(&oracle::to_umbnlst(&counts))
        );
    }
}

#[test]
fn the_root_share_is_calcminerreward_on_edge_values() {
    let mut cases = 0;
    let mut overflows = 0;
    for levels in level_patterns() {
        for taps in tap_patterns() {
            for &rpc in &edge_u128() {
                for &tap in &edge_u128() {
                    for level in [0u8, 1, 2, 48, 96] {
                        let expected = reference(rpc, tap, &levels, &taps, level);
                        assert_eq!(
                            root(rpc, tap, &levels, &taps, level),
                            expected,
                            "rpc {rpc} tap {tap} level {level} taps {:?}",
                            &taps[..3]
                        );
                        cases += 1;
                        overflows += usize::from(expected.is_none());
                    }
                }
            }
        }
    }
    // Both outcomes are exercised.
    assert!(overflows > 0 && overflows < cases, "{overflows}/{cases}");
}

#[test]
fn pseudo_random_inputs_agree_with_the_reference() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let edges = edge_u128();
    for _ in 0..3_000 {
        let mut levels = [0i64; 200];
        for c in levels.iter_mut().take(MAMABOARD_LEVELS) {
            *c = (next() % 4) as i64 * (next() % 1_000) as i64;
        }
        let mut taps = [0u64; MAMABOARD_LEVELS];
        for t in &mut taps {
            *t = match next() % 4 {
                0 => 0,
                1 => next() % 1_000_000,
                2 => next() >> (next() % 64),
                _ => u64::MAX - next() % 3,
            };
        }
        let pick = |r: u64| -> u128 {
            if r.is_multiple_of(2) {
                edges[(r / 2) as usize % edges.len()]
            } else {
                u128::from(r) << (r % 70)
            }
        };
        let (rpc, tap, level) = (
            pick(next()),
            pick(next()),
            (next() % MAMABOARD_LEVELS as u64) as u8,
        );
        assert_eq!(
            root(rpc, tap, &levels, &taps, level),
            reference(rpc, tap, &levels, &taps, level),
            "rpc {rpc} tap {tap} level {level}"
        );
    }
}

#[test]
fn rpc_and_tap_are_narrowed_like_the_reference() {
    let mut levels = [0; 200];
    levels[0] = 1;
    let mut taps = [0; MAMABOARD_LEVELS];
    taps[0] = 1;
    let base = root(7, 1, &levels, &taps, 0).unwrap();
    assert!(base > 0);
    // 2^64 + 7 narrows to 7; 2^64 narrows to 0.
    assert_eq!(root(P64 + 7, 1, &levels, &taps, 0), Some(base));
    assert_eq!(root(7, P64 + 1, &levels, &taps, 0), Some(base));
    assert_eq!(root(P64, 1, &levels, &taps, 0), Some(0));
    assert_eq!(root(7, P64, &levels, &taps, 0), Some(0));
    assert_eq!(reference(P64 + 7, P64 + 1, &levels, &taps, 0), Some(base));
}

#[test]
fn i128_overflow_is_a_refusal_in_both() {
    let mut levels = [0; 200];
    levels[0] = 1;
    // Denominator: real coefficients stay below 8 * 2^32, so 200 totals of
    // u64::MAX fit; the checked sum still matches the reference beyond that.
    let real = coefficients(&[1; 200]);
    assert!(real.iter().all(|&x| x <= 8 << 32));
    assert!(math::denominator(&real, &[u64::MAX; 200]).is_some());
    let wide = [u64::MAX; 200];
    assert_eq!(math::denominator(&wide, &wide), None);
    assert_eq!(math::compute_rmv(1, 1, &wide, 0, &wide), None);
    assert_eq!(oracle::compute_rmv_checked(1, 1, &wide, 0, &wide), None);
    let two = [u64::MAX, u64::MAX];
    assert_eq!(math::compute_rmv(1, 1, &two, 0, &[1, 1]), Some(0));
    assert_eq!(oracle::compute_rmv_checked(1, 1, &two, 0, &[1, 1]), Some(0));
    // Numerator: u64::MAX * u64::MAX already exceeds i128::MAX.
    let mut taps = [0; MAMABOARD_LEVELS];
    taps[0] = 1;
    assert_eq!(
        reference(u64::MAX.into(), u64::MAX.into(), &levels, &taps, 0),
        None
    );
    assert_eq!(
        root(u64::MAX.into(), u64::MAX.into(), &levels, &taps, 0),
        None
    );
    // tap = 1 with the largest rpc fits.
    assert!(root(u64::MAX.into(), 1, &levels, &taps, 0).is_some());
    assert_eq!(
        root(u64::MAX.into(), 1, &levels, &taps, 0),
        reference(u64::MAX.into(), 1, &levels, &taps, 0)
    );
    // A zero denominator gives zero before the numerator could overflow.
    assert_eq!(
        root(
            u64::MAX.into(),
            u64::MAX.into(),
            &levels,
            &[0; MAMABOARD_LEVELS],
            0
        ),
        Some(0)
    );
    assert_eq!(
        reference(
            u64::MAX.into(),
            u64::MAX.into(),
            &levels,
            &[0; MAMABOARD_LEVELS],
            0
        ),
        Some(0)
    );
}

#[test]
fn level_clamping_and_list_lengths_match_compute_rmv() {
    for n in [1usize, 2, 5, 97, 200] {
        let counts: Vec<u64> = (0..n as u64).map(|i| i % 3 + 1).collect();
        let b = oracle::build_bclst(&oracle::to_umbnlst(&counts));
        assert_eq!(b.len(), n);
        let taps: Vec<u64> = (0..n as u64).map(|i| i * 7 + 1).collect();
        for mbi in [0u64, 1, n as u64 - 1, n as u64, 199, 200, u64::MAX] {
            for (rpc, tap) in [(330_000i128, 1i128), (1, 1), (u64::MAX.into(), 1)] {
                assert_eq!(
                    math::compute_rmv(rpc, tap, &b, mbi, &taps),
                    oracle::compute_rmv_checked(rpc, tap, &b, mbi, &taps),
                    "n {n} mbi {mbi}"
                );
            }
        }
        // Lists of different length give 0, as does an empty list.
        let short = &taps[..n - 1];
        assert_eq!(math::compute_rmv(1, 1, &b, 0, short), Some(0));
        assert_eq!(oracle::compute_rmv(1, 1, &b, 0, short), 0);
    }
    assert_eq!(math::compute_rmv(1, 1, &[], 0, &[]), Some(0));
    // On the root, `B` and the tap vector always have 200 entries.
    assert_eq!(coefficients(&[0; 200]).len(), MAMABOARD_VECTOR_SIZE);
    assert_eq!(
        tap_vector(&[0; MAMABOARD_LEVELS]).len(),
        MAMABOARD_VECTOR_SIZE
    );
}

#[test]
fn adjustment_is_the_mobile_verifier_branch_including_boundaries() {
    for t in [0, 1, 1_000_000, 1_999_999_999, 2_000_000_000, 2_000_000_001] {
        for avg in [0, 1, 520_000] {
            for prev in [0, 1, 1_000_000, 1_000_000_000_000] {
                assert_eq!(
                    math::adjustment(0, avg, prev, t),
                    Some(oracle::adjustment(0, avg, prev, t))
                );
            }
        }
    }
    assert_eq!(math::adjustment(u128::MAX, 1, 1, 0), None);
    assert_eq!(math::adjustment(0, u128::MAX, 1, 1), None);
}

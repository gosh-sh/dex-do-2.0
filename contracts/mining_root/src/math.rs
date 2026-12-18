#![allow(clippy::ptr_arg)]
// Integer arithmetic copied from tvm-sdk fd76a8a (v3.0.6.an), token.rs.
use alloc::vec::Vec;
const ONE_Q32: i64 = 1i64 << 32;
const TOTALSUPPLY: u128 = 10_400_000_000_000_000_000;
const TTMT: u128 = 2_000_000_000;
const KM_Q32: i64 = 42_950; // KM * 2 ^ 32 = 1e-5 * 2 ^ 32
const ONE_PLUS_KM: i64 = ONE_Q32 + KM_Q32;
const KRMV_NUM: u128 = 225;
const KRMV_DEN: u128 = 1000;
const UM_Q64: i64 = 106_188_087_029; // -ln(KM / (KM + 1)) / TTMT * 2^64 = -ln(1e-5 / (1 + 1e-5)) / 2e9 * 2^64

// e^(−n), n = 0...12 in Q‑32
const EXP_NEG_VAL_Q32: [i64; 13] = [
    4_294_967_296,
    1_580_030_169,
    581_260_615,
    213_833_830,
    78_665_070,
    28_939_262,
    10_646_160,
    3_916_503,
    1_440_801,
    530_041,
    194_991,
    71_733,
    26_389,
];

// Maclaurin coeffs
const MAC_EXP_NEG_COEFF_Q32: [i64; 9] = [
    4_294_967_296,  // 1 * 2^32
    -4_294_967_296, // -1 * 2^32
    2_147_483_648,  // 1/2!  * 2^32
    -715_827_883,   // -1/3! * 2^32
    178_956_971,    // 1/4! * 2^32
    -35_791_394,    // -1/5! 2^32
    5_965_232,      // 1/6! * 2^32
    -852_176,       // -1/7! * 2^32
    106_522,        // 1/8! * 2^32
];

const MV_FRAC_BITS: u32 = 32;
const ONE: i128 = 1i128 << MV_FRAC_BITS;

const MV_X1: i128 = 0;
const MV_X2: i128 = 1_288_490_189; // 0.3 * 2^32
const MV_X3: i128 = 3_006_477_107; // 0.7 * 2^32
const MV_X4: i128 = 4_294_967_296; // 1.0 * 2^32
const MV_Y1: i128 = 0;
const MV_Y2: i128 = 286_461_212; // 0.066696948409 * 2^32
const MV_Y3: i128 = 8_589_934_592; // 2 * 2^32
const MV_Y4: i128 = 34_359_738_368; // 8 * 2^32
const MV_K1: i128 = 42_949_672_960; // 10 * 2^32
const MV_K2: i128 = 8_135_370_769; // 1.894163612445 * 2^32
const MV_K3: i128 = 77_309_390_134; // 17.999995065464 * 2^32

// e^n for n = 0..18 in Q32.32
const E_INT: [i128; 19] = [
    4_294_967_296,
    11_674_931_555,
    31_735_754_293,
    86_266_724_208,
    234_497_268_814,
    637_429_664_642,
    1_732_713_474_316,
    4_710_003_551_159,
    12_803_117_065_094,
    34_802_480_465_680,
    94_602_950_235_157,
    257_157_480_542_844,
    699_026_506_411_923,
    1_900_151_049_990_741,
    5_165_146_070_517_207,
    14_040_322_704_823_566,
    38_165_554_074_222_850,
    103_744_732_113_031_053,
    282_007_420_101_203_878,
];

fn exp_neg_q32(v_q32: i64) -> i64 {
    let n = (v_q32 >> 32) as usize;
    if n >= EXP_NEG_VAL_Q32.len() {
        return 0;
    }
    let f = v_q32 & (ONE_Q32 - 1);
    let int_part = EXP_NEG_VAL_Q32[n];
    let frac_part = horner_q32(f, &MAC_EXP_NEG_COEFF_Q32);
    ((int_part as i128 * frac_part as i128) >> 32) as i64
}

fn calc_mbk(t: u128, krk_num: u128, krk_den: u128) -> u128 {
    let mbk: u128 = if t > TTMT {
        TOTALSUPPLY
    } else {
        let v_q32 = ((UM_Q64 as i128 * t as i128 + (1 << 31)) >> 32) as i64;
        let exp_q32 = exp_neg_q32(v_q32);
        let diff_q32 = ONE_Q32 - exp_q32;
        let prod_q32 = ((ONE_PLUS_KM as i128 * diff_q32 as i128) >> 32) as i64;
        ((TOTALSUPPLY as i128 * prod_q32 as i128) >> 32) as u128
    };
    (mbk * krk_num) / krk_den
}

/// Total NACKL emission (all streams) `t` seconds after the network start.
pub fn circulating(t: u128) -> u128 {
    calc_mbk(t, 1, 1)
}

pub fn to_umbnlst(weights: &Vec<u64>) -> Vec<u64> {
    let wsum: u128 = weights.iter().map(|&w| w as u128).sum();
    const M: u128 = 1u128 << 32;

    let mut acc: u128 = 0;
    let mut cur: u128 = 0;
    let mut out: Vec<u64> = Vec::with_capacity(weights.len() + 1);
    out.push(0);

    for &w in weights {
        if wsum == 0 {
            out.push(0);
            continue;
        }
        acc += M * (w as u128);
        let ticks = acc / wsum;
        acc -= ticks * wsum;
        cur += ticks;
        out.push(cur as u64);
    }
    out
}

pub fn build_bclst(umbnlst: &[u64]) -> Vec<u64> {
    let len = umbnlst.len();
    let mut bclst = Vec::new();

    if len < 2 {
        return bclst;
    }

    for i in 0..(len - 1) {
        let dl = umbnlst[i] as i128;
        let dr = umbnlst[i + 1] as i128;
        let bc_i = boost_coef_fp(dl, dr);
        let mut bc: u64 = if bc_i <= 0 { 0 } else { bc_i as u64 };

        let width_i = dr - dl;
        if width_i <= 0 {
            bc = 0;
        } else {
            let width: u128 = width_i as u128;
            let one: u128 = 1u128 << 32;
            let num: u128 = (bc as u128) * one;
            bc = (num / width) as u64;
        }
        bclst.push(bc);
    }
    bclst
}

/// TVM `compute_rmv` with the node's `overflow-checks = true`: `None` where
/// the reference panics (an `i128` overflow of the denominator or the
/// numerator), otherwise the same value.
pub fn compute_rmv(
    rpc: i128,
    tap_num: i128,
    bclst: &[u64],
    mbi: u64,
    taplst: &[u64],
) -> Option<i128> {
    if bclst.is_empty() || taplst.len() != bclst.len() {
        return Some(0);
    }
    rmv(rpc, tap_num, bclst, mbi, denominator(bclst, taplst)?)
}

/// The `compute_rmv` denominator `sum(taplst[j] * bclst[j])` in `i128`;
/// `None` on overflow. Callers check the list lengths first.
pub fn denominator(bclst: &[u64], taplst: &[u64]) -> Option<i128> {
    bclst.iter().zip(taplst).try_fold(0i128, |d, (&b, &t)| {
        d.checked_add((t as i128).checked_mul(b as i128)?)
    })
}

/// The rest of `compute_rmv` for a precomputed denominator: the level is
/// clamped to the last one and `rpc * tap_num * bclst[mbi]` is floored by the
/// denominator; `None` on overflow.
pub fn rmv(rpc: i128, tap_num: i128, bclst: &[u64], mbi: u64, denom: i128) -> Option<i128> {
    let len = bclst.len();
    if len == 0 || denom == 0 {
        return Some(0);
    }
    let new_mbi = if mbi >= len as u64 {
        len as u64 - 1
    } else {
        mbi
    };
    let numer = rpc
        .checked_mul(tap_num)?
        .checked_mul(bclst[new_mbi as usize] as i128)?;
    Some(numer / denom)
}

fn horner_q32<const N: usize>(f_q32: i64, coeffs: &[i64; N]) -> i64 {
    let mut acc = coeffs[N - 1];
    for &c in coeffs[..N - 1].iter().rev() {
        acc = (((acc as i128 * f_q32 as i128) >> 32) as i64) + c;
    }
    acc
}

fn mul_fp_128(a: i128, b: i128) -> i128 {
    (a * b) >> MV_FRAC_BITS
}
fn div_fp_128(a: i128, b: i128) -> i128 {
    (a << MV_FRAC_BITS) / b
}
fn add_fp_128(a: i128, b: i128) -> i128 {
    a + b
}

fn exp_fp(x_fp: i128) -> i128 {
    let n = (x_fp >> MV_FRAC_BITS) as usize;
    let f = x_fp & (ONE - 1);
    let en = E_INT[n];
    let mut term = ONE;
    let mut sum = ONE;
    for k in 1..=7 {
        term = mul_fp_128(term, f); // f^k
        term = div_fp_128(term, (k as i128) * ONE); // f^k / k!
        sum = add_fp_128(sum, term);
    }
    mul_fp_128(en, sum)
}

fn bc_integral_fp(bl: i128, br: i128, xl: i128, xr: i128, yd: i128, yu: i128, k: i128) -> i128 {
    let dx = xr - xl;
    let k_div = div_fp_128(k, dx);
    let expk = exp_fp(k);
    let term1 = mul_fp_128(
        mul_fp_128(yu - yd, dx),
        add_fp_128(
            exp_fp(mul_fp_128(k_div, br - xl)),
            -exp_fp(mul_fp_128(k_div, bl - xl)),
        ),
    );
    let term2 = mul_fp_128(
        mul_fp_128(k, br - bl),
        add_fp_128(mul_fp_128(yd, expk), -yu),
    );
    div_fp_128(
        add_fp_128(term1, term2),
        mul_fp_128(k, add_fp_128(expk, -ONE)),
    )
}

fn boost_coef_fp(dl: i128, dr: i128) -> i128 {
    let mut bc = 0i128;
    if (MV_X1..=MV_X2).contains(&dl) {
        if (MV_X1..=MV_X2).contains(&dr) {
            bc = bc_integral_fp(dl, dr, MV_X1, MV_X2, MV_Y1, MV_Y2, MV_K1);
        } else if MV_X2 < dr && dr <= MV_X3 {
            bc = bc_integral_fp(dl, MV_X2, MV_X1, MV_X2, MV_Y1, MV_Y2, MV_K1)
                + bc_integral_fp(MV_X2, dr, MV_X2, MV_X3, MV_Y2, MV_Y3, MV_K2);
        } else if MV_X3 < dr && dr <= MV_X4 {
            bc = bc_integral_fp(dl, MV_X2, MV_X1, MV_X2, MV_Y1, MV_Y2, MV_K1)
                + bc_integral_fp(MV_X2, MV_X3, MV_X2, MV_X3, MV_Y2, MV_Y3, MV_K2)
                + bc_integral_fp(MV_X3, dr, MV_X3, MV_X4, MV_Y3, MV_Y4, MV_K3);
        }
    } else if MV_X2 < dl && dl <= MV_X3 {
        if MV_X2 < dr && dr <= MV_X3 {
            bc = bc_integral_fp(dl, dr, MV_X2, MV_X3, MV_Y2, MV_Y3, MV_K2);
        } else if MV_X3 < dr && dr <= MV_X4 {
            bc = bc_integral_fp(dl, MV_X3, MV_X2, MV_X3, MV_Y2, MV_Y3, MV_K2)
                + bc_integral_fp(MV_X3, dr, MV_X3, MV_X4, MV_Y3, MV_Y4, MV_K3);
        }
    } else if MV_X3 < dl && dl <= MV_X4 && MV_X3 < dr && dr <= MV_X4 {
        bc = bc_integral_fp(dl, dr, MV_X3, MV_X4, MV_Y3, MV_Y4, MV_K3);
    }
    bc
}

/// CALCBMMVREWARDADJ, mobile-verifier branch (is_bm=false).
/// Governance validates arithmetic before entering the unchanged expression.
pub fn adjustment(mbmt: u128, mut drbmavg: u128, rbmprev: u128, t: u128) -> Option<u128> {
    let rbmmin = if t < TTMT { rbmprev / 3 * 2 } else { 0 };
    if drbmavg == 0 {
        drbmavg = 1;
    }
    let at = t.checked_add(drbmavg)?;
    // For t <= TTMT, bound casts and multiplication in calc_mbk exactly as the reference.
    if at <= TTMT && at > i64::MAX as u128 {
        return None;
    }
    let scheduled = calc_mbk(at, KRMV_NUM, KRMV_DEN);
    if mbmt > scheduled {
        return None;
    }
    Some((((scheduled - mbmt) / drbmavg).max(rbmmin)).min(rbmprev))
}

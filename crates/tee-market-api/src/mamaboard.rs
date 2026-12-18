//! The shared mamaboard catalog. Level zero has no purchase price.

pub const SERIES_LEVELS: u8 = 24;
pub const SERIES_BYTES: usize = SERIES_LEVELS as usize * ENTRY_BYTES;
const ENTRY_BYTES: usize = 13;
pub const CHANCE_ONE: u32 = 1_000_000_000;
pub const CERTAIN_LEVEL: u8 = 72;
pub const INITIAL_RESET: u8 = 72;
/// The reward vector has 200 slots including level zero. Only complete series
/// fit the catalog, with one internal event class per series.
pub const MAX_SERIES: u8 = ((crate::MAMABOARD_VECTOR_SIZE - 1) / SERIES_LEVELS as usize) as u8;
pub const MAX_CATALOG_LEVEL: u8 = MAX_SERIES * SERIES_LEVELS;
pub const SERIES_EVENT: &str = "tee.mamaboard.series";

pub type Series = [(u64, u32, u8); SERIES_LEVELS as usize];

pub const fn series_of(level: u8) -> u8 {
    level.div_ceil(SERIES_LEVELS)
}

pub const fn series_class(series: u8) -> u64 {
    series as u64
}

/// Read a complete series.
pub fn decode_series(series: u8, packed: &[u8]) -> Option<Series> {
    if !(1..=MAX_SERIES).contains(&series) || packed.len() != SERIES_BYTES {
        return None;
    }
    let mut levels = [(0, 0, 0); SERIES_LEVELS as usize];
    let first = (series - 1) * SERIES_LEVELS + 1;
    for ((level, entry), number) in levels
        .iter_mut()
        .zip(packed.as_chunks::<ENTRY_BYTES>().0)
        .zip(first..)
    {
        let price = u64::from_le_bytes(entry[..8].try_into().ok()?);
        let chance = u32::from_le_bytes(entry[8..12].try_into().ok()?);
        let reset = entry[12];
        if price == 0
            || chance > CHANCE_ONE
            || (number <= CERTAIN_LEVEL && chance != CHANCE_ONE)
            || reset >= number
        {
            return None;
        }
        *level = (price, chance, reset);
    }
    Some(levels)
}

pub fn pack_series(levels: &Series) -> [u8; SERIES_BYTES] {
    let mut packed = [0; SERIES_BYTES];
    for (entry, (price, chance, reset)) in packed
        .as_chunks_mut::<ENTRY_BYTES>()
        .0
        .iter_mut()
        .zip(levels)
    {
        entry[..8].copy_from_slice(&price.to_le_bytes());
        entry[8..12].copy_from_slice(&chance.to_le_bytes());
        entry[12] = *reset;
    }
    packed
}

/// Default rollback for an attempt to reach `level` (Mamaboard v18).
/// The first probabilistic attempt stays at 72; later failures lose one
/// level relative to the board before the attempt.
pub const fn initial_reset(level: u8) -> u8 {
    if level <= CERTAIN_LEVEL {
        0
    } else if level == CERTAIN_LEVEL + 1 {
        INITIAL_RESET
    } else {
        level - 2
    }
}

/// Deployment values. Purchase calls read snapshots from the catalog.
pub const PRICES: &[u128] = &[
    1000, 1500, 5000, 5000, 5000, 7500, 20000, 20000, 25000, 30000, 40000, 45000, 45000, 50000,
    80000, 90000, 90000, 90000, 90000, 90000, 120000, 120000, 120000, 120000, 2000, 3000, 10000,
    10000, 10000, 15000, 40000, 40000, 50000, 60000, 80000, 90000, 90000, 100000, 160000, 180000,
    180000, 180000, 180000, 180000, 240000, 240000, 240000, 240000, 8000, 12000, 40000, 40000,
    40000, 60000, 160000, 160000, 200000, 240000, 320000, 360000, 360000, 400000, 640000, 720000,
    720000, 720000, 720000, 720000, 960000, 960000, 960000, 960000, 141680, 212520, 708400, 708400,
    708400, 1062600, 2833600, 2833600, 3542000, 4250400, 5667200, 6375600, 6375600, 7084000,
    11334400, 12751200, 12751200, 12751200, 12751200, 12751200, 17001600, 17001600, 17001600,
    17001600,
];
pub const CHANCES_PPB: &[u32] = &[
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000, 1000000000,
    800000000, 786956522, 773913043, 760869565, 747826087, 734782609, 721739130, 708695652,
    695652174, 682608696, 669565217, 656521739, 643478261, 630434783, 617391304, 604347826,
    591304348, 578260870, 565217391, 552173913, 539130435, 526086957, 513043478, 500000000,
];

pub const MAX_LEVEL: u8 = PRICES.len() as u8;
pub const MAMABOARD_LEVELS: usize = PRICES.len() + 1;
// CALCMINERREWARD has exactly 200 slots: no level >= 200 is representable.
const _: () = assert!(MAMABOARD_LEVELS <= crate::MAMABOARD_VECTOR_SIZE);
const _: () = assert!(PRICES.len() == CHANCES_PPB.len());
const _: () = assert!(PRICES.len().is_multiple_of(SERIES_LEVELS as usize));
const _: () = assert!(MAX_LEVEL <= MAX_CATALOG_LEVEL);
const _: () = assert!(MAX_SERIES <= 64);

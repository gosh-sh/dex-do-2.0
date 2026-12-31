//! The price list of an offer as the programs of a deal use it: the names of its lines and the sums
//! that no contract makes.
use tee_market_api::{Hash, LineCount, RateKey, RateLine, Rates, PRICE_UNIT_TOKENS};

/// The kinds of the lines (market G3).
pub mod kind {
    pub const INPUT: u8 = 0;
    pub const CACHED: u8 = 1;
    pub const WRITE_SHORT: u8 = 2;
    pub const WRITE_LONG: u8 = 3;
    pub const OUTPUT: u8 = 4;
    pub const REASONING: u8 = 5;
    pub const PICTURE_TOKENS_IN: u8 = 6;
    pub const CACHED_PICTURE: u8 = 7;
    pub const SOUND_TOKENS_IN: u8 = 8;
    pub const CACHED_SOUND: u8 = 9;
    pub const FILM_TOKENS_IN: u8 = 10;
    pub const CACHED_FILM: u8 = 11;
    pub const PICTURE_TOKENS: u8 = 12;
    pub const SOUND_TOKENS: u8 = 13;
    pub const FILM_TOKENS: u8 = 14;
    pub const PICTURE: u8 = 15;
    pub const PICTURE_IN: u8 = 16;
    pub const FILM: u8 = 17;
    pub const FILM_IN: u8 = 18;
    pub const SOUND: u8 = 19;
    pub const SOUND_IN: u8 = 20;
    pub const CHARACTERS: u8 = 21;
    pub const FILM_AREA: u8 = 22;
    pub const RUN_TIME: u8 = 23;
    pub const REQUEST: u8 = 24;
    pub const TOOL_CALL: u8 = 25;

    /// The names of the kinds for people and for the seller's config, by number.
    pub const NAMES: [&str; 26] = [
        "input",
        "cached input",
        "short cache write",
        "long cache write",
        "output",
        "reasoning",
        "picture tokens in",
        "cached picture tokens in",
        "sound tokens in",
        "cached sound tokens in",
        "film tokens in",
        "cached film tokens in",
        "picture tokens",
        "sound tokens",
        "film tokens",
        "picture",
        "picture in",
        "film",
        "film in",
        "sound",
        "sound in",
        "characters",
        "film area",
        "run time",
        "request",
        "tool call",
    ];
}

/// The number of pricing methods: a Book opens for `flags` below it.
pub const METHODS: u64 = 8;

/// The used lines of a request: numbers rising, counts above 0.
pub type Counts = Vec<LineCount>;

/// The used lines as (line number, count).
pub fn pairs(counts: &[LineCount]) -> Vec<(u16, u32)> {
    counts.iter().map(|used| (used.line, used.count)).collect()
}

/// A line that applies to every size, variant and length.
pub const fn line(kind: u8, price: u64) -> RateLine {
    RateLine {
        kind,
        size: 0,
        variant: 0,
        up_to: u32::MAX,
        price,
    }
}

pub const fn key(kind: u8, size: u8, variant: u8) -> RateKey {
    RateKey {
        kind,
        size,
        variant,
    }
}

pub trait PriceList {
    /// The list of a chat model: for each length `up_to` the prices of the input, the cached
    /// input, the short and the long cache write and the output.
    fn chat(text_sha256: Hash, rows: &[(u32, [u64; 5])]) -> Self;
    /// G3: the price of a request, with one rounding.
    fn price(&self, counts: &[LineCount]) -> Option<u128>;
    /// The greatest length of a request that is priced by its tokens; 0 without tokens. In the
    /// list of a chat model it is the offered context length.
    fn context_length(&self) -> u32;
    /// The highest price of the tokens of a request within the model's `context` and with at
    /// most `max_tokens` tokens of output; `None` when these are more than the context.
    fn highest(&self, context: u32, max_tokens: Option<u32>) -> Option<u128>;
    /// The input, cached and output tokens of a request; 0 for work without tokens.
    fn tokens(&self, counts: &[LineCount]) -> [u64; 3];
}

impl PriceList for Rates {
    fn chat(text_sha256: Hash, rows: &[(u32, [u64; 5])]) -> Self {
        let lines = (0..5u8)
            .flat_map(|kind| {
                rows.iter().map(move |(up_to, prices)| RateLine {
                    up_to: *up_to,
                    ..line(kind, prices[usize::from(kind)])
                })
            })
            .collect();
        Self { text_sha256, lines }
    }
    fn price(&self, counts: &[LineCount]) -> Option<u128> {
        let sum = counts.iter().try_fold(0u128, |sum, used| {
            let price = self.lines.get(usize::from(used.line))?.price;
            sum.checked_add(u128::from(used.count) * u128::from(price))
        })?;
        Some(sum / PRICE_UNIT_TOKENS)
    }
    fn context_length(&self) -> u32 {
        let tokens = self.lines.iter().filter(|l| l.key().is_token());
        tokens.map(|line| line.up_to).max().unwrap_or(0)
    }
    fn highest(&self, context: u32, max_tokens: Option<u32>) -> Option<u128> {
        let m = max_tokens.unwrap_or(context);
        if m > context {
            return None;
        }
        let mut ends: Vec<u32> = self
            .lines
            .iter()
            .filter(|line| line.key().is_token())
            .map(|line| line.up_to.min(context))
            .collect();
        ends.push(context);
        ends.sort_unstable();
        ends.dedup();
        let highest = |input: bool, length: u32| {
            let same = self
                .lines
                .iter()
                .filter(|l| l.key().is_token() && l.key().is_input() == input);
            same.filter_map(|l| self.find(l.key(), length.into()))
                .map(|(_, line)| line.price)
                .max()
                .unwrap_or(0)
        };
        let mut largest = 0u128;
        let mut a = 0;
        for b in ends {
            let (p, q) = (highest(true, b), highest(false, b));
            let i = if q > p { (context - m).clamp(a, b) } else { b };
            let o = m.min(context - i);
            let total = u128::from(i) * u128::from(p) + u128::from(o) * u128::from(q);
            largest = largest.max(total);
            a = b.saturating_add(1);
        }
        Some(largest.div_ceil(PRICE_UNIT_TOKENS))
    }
    fn tokens(&self, counts: &[LineCount]) -> [u64; 3] {
        let mut sums = [0; 3];
        for used in counts {
            let Some(key) = self.lines.get(usize::from(used.line)).map(|l| l.key()) else {
                continue;
            };
            let count = u64::from(used.count);
            if key.is_token() && key.is_input() {
                sums[0] += count;
                if matches!(key.kind, 1 | 7 | 9 | 11) {
                    sums[1] += count;
                }
            } else if key.is_token() {
                sums[2] += count;
            }
        }
        sums
    }
}

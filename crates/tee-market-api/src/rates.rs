//! Market G3/G4/G10/G12 version-five price lists and request certificates.
//! Fresh market: the only accepted wire uses numeric rate keys and TMU5.
use crate::{
    canonical_endpoint, Address, CoveredOrder, CoveredTerms, Decode, DecodeError, Encode, Hash,
    ModelName, Protected, ProtectedSell, PublicKey, Reader, Registration, Signature,
    PRICE_UNIT_TOKENS,
};
use alloc::vec::Vec;

pub const MAX_MESSAGE_BODY: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RateKey {
    pub kind: u8,
    pub size: u8,
    pub variant: u8,
}
impl RateKey {
    pub const fn valid(self) -> bool {
        match self.kind {
            14 | 17 | 18 | 22 => self.size <= 8 && self.variant <= 10,
            15 => self.size <= 5 && self.variant <= 3,
            0..=25 => self.size == 0 && self.variant == 0,
            _ => false,
        }
    }
    pub const fn is_token(self) -> bool {
        self.kind <= 14
    }
    pub const fn is_input(self) -> bool {
        matches!(self.kind, 0..=3 | 6..=11 | 16 | 18 | 20 | 21)
    }
    pub const fn is_result(self) -> bool {
        matches!(self.kind, 4 | 5 | 12..=15 | 17 | 19 | 22 | 23)
    }
    pub const fn side(self) -> u8 {
        if self.is_input() {
            0
        } else if self.is_result() {
            1
        } else {
            2
        }
    }
    pub const fn unit(self) -> u64 {
        match self.kind {
            0..=14 => 0,
            15 | 16 => 1,
            17 | 18 => 2,
            19 | 20 => 3,
            21 => 4,
            22 => 5,
            23 => 6,
            _ => 7,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLine {
    pub kind: u8,
    pub size: u8,
    pub variant: u8,
    pub up_to: u32,
    pub price: u64,
}
impl RateLine {
    pub const fn key(self) -> RateKey {
        RateKey {
            kind: self.kind,
            size: self.size,
            variant: self.variant,
        }
    }
}
/// Source convenience for constructing chat lists, never an old wire decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub input: u64,
    pub cached: u64,
    pub write_short: u64,
    pub write_long: u64,
    pub output: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateRow {
    pub up_to: u32,
    pub prices: Prices,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rates {
    pub text_sha256: Hash,
    pub lines: Vec<RateLine>,
}
impl Rates {
    pub const HEAD_LEN: usize = 34;
    pub const LINE_LEN: usize = 15;
    // Strict wire bound: at least one one-line result must fit a closed report
    // (150 bytes for its fixed fields/count, ABI wrapper, and the 27-byte row).
    pub const MAX_LINES: usize =
        (MAX_MESSAGE_BODY - 4 - 148 - 2 - 27 - Self::HEAD_LEN) / Self::LINE_LEN;
    pub fn from_chat(rows: Vec<RateRow>) -> Self {
        let mut lines = Vec::with_capacity(rows.len() * 5);
        for kind in 0..5 {
            for row in &rows {
                let prices = [
                    row.prices.input,
                    row.prices.cached,
                    row.prices.write_short,
                    row.prices.write_long,
                    row.prices.output,
                ];
                lines.push(RateLine {
                    kind,
                    size: 0,
                    variant: 0,
                    up_to: row.up_to,
                    price: prices[kind as usize],
                });
            }
        }
        Self {
            text_sha256: hash(&[]),
            lines,
        }
    }
    pub fn bytes_len(&self) -> usize {
        Self::HEAD_LEN + Self::LINE_LEN * self.lines.len()
    }
    pub fn digest(&self) -> Hash {
        hash(&self.to_bytes())
    }
    pub fn valid(&self) -> bool {
        if self.lines.is_empty()
            || self.lines.len() > Self::MAX_LINES
            || !self.lines.iter().all(|l| l.key().valid())
            || !self
                .lines
                .windows(2)
                .all(|p| (p[0].key(), p[0].up_to) < (p[1].key(), p[1].up_to))
        {
            return false;
        }
        // A seller may split invoices, but not one signed request. At most
        // one tier of each distinct key is usable. Guarantee even that row can
        // traverse the closed report for every admitted list.
        let keys = 1 + self
            .lines
            .windows(2)
            .filter(|p| p[0].key() != p[1].key())
            .count();
        if 4 + 148 + 2 + 21 + 6 * keys + self.bytes_len() > MAX_MESSAGE_BODY {
            return false;
        }
        self.lines.iter().filter(|l| l.kind == 1).all(|l| {
            self.lines
                .binary_search_by_key(
                    &(
                        RateKey {
                            kind: 0,
                            size: 0,
                            variant: 0,
                        },
                        l.up_to,
                    ),
                    |r| (r.key(), r.up_to),
                )
                .ok()
                .is_none_or(|i| l.price <= self.lines[i].price)
        })
    }
    pub fn method(&self) -> Option<u64> {
        if !self.valid() {
            return None;
        }
        let paid = self.lines.iter().any(|l| l.price > 0);
        let mut results = 0u8;
        let mut inputs = 0u8;
        for l in &self.lines {
            if paid && l.price == 0 {
                continue;
            }
            let key = l.key();
            let bit = 1u8 << key.unit();
            if key.is_result() {
                results |= bit;
            } else if key.is_input() {
                inputs |= bit;
            }
        }
        if results != 0 {
            if paid && results.count_ones() > 1 {
                return None;
            }
            return Some(results.trailing_zeros().into());
        }
        if inputs != 0 {
            return Some(inputs.trailing_zeros().into());
        }
        Some(7)
    }
    fn exact(&self, key: RateKey, length: u64) -> Option<(u16, &RateLine)> {
        let start = self.lines.partition_point(|l| l.key() < key);
        let end = self.lines.partition_point(|l| l.key() <= key);
        if start == end {
            return None;
        }
        let i = start + self.lines[start..end].partition_point(|l| u64::from(l.up_to) < length);
        let i = i.min(end - 1);
        Some((u16::try_from(i).ok()?, &self.lines[i]))
    }
    /// Specific dimensions win over wildcards. A historical wildcard key must
    /// never imply knowledge of a specific dimension.
    pub fn find(&self, key: RateKey, length: u64) -> Option<(u16, &RateLine)> {
        if !key.valid() {
            return None;
        }
        for k in [
            key,
            RateKey { variant: 0, ..key },
            RateKey { size: 0, ..key },
            RateKey {
                size: 0,
                variant: 0,
                ..key
            },
        ] {
            if let Some(line) = self.exact(k, length) {
                return Some(line);
            }
        }
        if key.is_token() {
            self.exact(
                RateKey {
                    kind: if key.is_input() { 0 } else { 4 },
                    size: 0,
                    variant: 0,
                },
                length,
            )
        } else {
            None
        }
    }
    /// G3 opening deposit is one million tokens at the most expensive token line.
    /// Non-token work has no token deposit; the buyer supplies the due.
    pub fn reserve(&self, _max_tokens: Option<u32>) -> Option<u128> {
        self.valid().then(|| {
            self.lines
                .iter()
                .filter(|l| l.key().is_token())
                .map(|l| u128::from(l.price))
                .max()
                .unwrap_or(0)
        })
    }
    /// Source helper for existing chat pricing callers, not a legacy record.
    pub fn amount(
        &self,
        input: u64,
        cached: u64,
        short: u64,
        long: u64,
        output: u64,
    ) -> Option<u128> {
        if !self.valid() {
            return None;
        }
        let ordinary = input
            .checked_sub(cached)?
            .checked_sub(short)?
            .checked_sub(long)?;
        [ordinary, cached, short, long, output]
            .into_iter()
            .enumerate()
            .try_fold(0u128, |sum, (kind, count)| {
                if count == 0 {
                    return Some(sum);
                };
                let p = self
                    .find(
                        RateKey {
                            kind: kind as u8,
                            size: 0,
                            variant: 0,
                        },
                        input,
                    )?
                    .1
                    .price;
                sum.checked_add(u128::from(count) * u128::from(p))
            })
            .map(|n| n / PRICE_UNIT_TOKENS)
    }
}
fn hash(bytes: &[u8]) -> Hash {
    #[cfg(target_arch = "wasm32")]
    {
        avm_contract_sdk::crypto::sha256(bytes)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes).into()
    }
}
impl Encode for Rates {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.text_sha256);
        out.extend_from_slice(&(self.lines.len() as u16).to_be_bytes());
        for l in &self.lines {
            out.extend_from_slice(&[l.kind, l.size, l.variant]);
            out.extend_from_slice(&l.up_to.to_be_bytes());
            out.extend_from_slice(&l.price.to_be_bytes());
        }
    }
}
impl Decode for Rates {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let text_sha256 = r.array()?;
        let count = usize::from(u16::from_be_bytes(r.array()?));
        if count == 0 || count > Self::MAX_LINES || count * Self::LINE_LEN > r.remaining() {
            return Err(DecodeError::Invalid);
        };
        let mut lines = Vec::with_capacity(count);
        for _ in 0..count {
            lines.push(RateLine {
                kind: r.get()?,
                size: r.get()?,
                variant: r.get()?,
                up_to: u32::from_be_bytes(r.array()?),
                price: u64::from_be_bytes(r.array()?),
            });
        }
        let rates = Self { text_sha256, lines };
        if !rates.valid() {
            return Err(DecodeError::Invalid);
        };
        Ok(rates)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineCount {
    pub line: u16,
    pub count: u32,
}
fn valid_usage(usage: &[LineCount], status: u8) -> bool {
    usage.len() <= Rates::MAX_LINES
        && match status {
            1 | 6 => {
                usage.iter().all(|u| u.count > 0) && usage.windows(2).all(|p| p[0].line < p[1].line)
            }
            3..=5 => usage.is_empty(),
            _ => false,
        }
}
fn encode_usage(usage: &[LineCount], out: &mut Vec<u8>) {
    out.extend_from_slice(&(usage.len() as u16).to_be_bytes());
    for u in usage {
        out.extend_from_slice(&u.line.to_be_bytes());
        out.extend_from_slice(&u.count.to_be_bytes());
    }
}
fn decode_usage(r: &mut Reader<'_>) -> Result<Vec<LineCount>, DecodeError> {
    let n = usize::from(u16::from_be_bytes(r.array()?));
    if n > Rates::MAX_LINES || n * 6 > r.remaining() {
        return Err(DecodeError::Invalid);
    };
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(LineCount {
            line: u16::from_be_bytes(r.array()?),
            count: u32::from_be_bytes(r.array()?),
        });
    }
    Ok(v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate(pub Vec<u8>);
impl Certificate {
    pub fn preimage(&self) -> &[u8] {
        &self.0[..self.0.len().saturating_sub(64)]
    }
    pub fn signature(&self) -> Signature {
        self.0
            .get(self.0.len().saturating_sub(64)..)
            .and_then(|b| b.try_into().ok())
            .unwrap_or([0; 64])
    }
    pub fn fields(&self) -> Option<Tmu5> {
        Tmu5::parse(self.preimage())
    }
}
impl Encode for Certificate {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}
impl Decode for Certificate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let v = r.bytes(r.remaining())?.to_vec();
        if v.len() < 177 || v.len() > 177 + 6 * Rates::MAX_LINES || (v.len() - 177) % 6 != 0 {
            return Err(DecodeError::Invalid);
        };
        Ok(Self(v))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tmu5 {
    pub miner_pubkey: PublicKey,
    pub context: Hash,
    pub model_hash: Hash,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub status: u8,
    pub code: u16,
    pub usage: Vec<LineCount>,
}
impl Tmu5 {
    pub const MIN_PREIMAGE_LEN: usize = 113;
    pub fn valid_usage(&self) -> bool {
        valid_usage(&self.usage, self.status)
    }
    pub fn parse(p: &[u8]) -> Option<Self> {
        let mut r = Reader::new(p);
        if r.bytes(4).ok()? != b"TMU5" {
            return None;
        };
        let t = Self {
            miner_pubkey: r.get().ok()?,
            context: r.get().ok()?,
            model_hash: r.get().ok()?,
            first_token_ms: u32::from_be_bytes(r.array().ok()?),
            generation_ms: u32::from_be_bytes(r.array().ok()?),
            status: r.get().ok()?,
            code: u16::from_be_bytes(r.array().ok()?),
            usage: decode_usage(&mut r).ok()?,
        };
        (r.is_empty() && t.valid_usage()).then_some(t)
    }
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = b"TMU5".to_vec();
        out.extend_from_slice(&self.miner_pubkey);
        out.extend_from_slice(&self.context);
        out.extend_from_slice(&self.model_hash);
        out.extend_from_slice(&self.first_token_ms.to_be_bytes());
        out.extend_from_slice(&self.generation_ms.to_be_bytes());
        out.push(self.status);
        out.extend_from_slice(&self.code.to_be_bytes());
        encode_usage(&self.usage, &mut out);
        out
    }
}

macro_rules! record {($name:ident{$($field:ident),* $(,)?})=>{
 impl Encode for $name {fn encode(&self,out:&mut Vec<u8>){$(self.$field.encode(out);)*}}
 impl Decode for $name {fn decode(r:&mut Reader<'_>)->Result<Self,DecodeError>{Ok(Self{$($field:r.get()?,)*})}}
}}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedEntry {
    pub status: u8,
    pub code: u16,
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    pub write_short: u64,
    pub write_long: u64,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub amount: u128,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TokenTotals {
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    pub write_short: u64,
    pub write_long: u64,
}
/// A signed request number followed by the variable TMU5 usage and timing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceRow {
    pub n: u64,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub status: u8,
    pub code: u16,
    pub usage: Vec<LineCount>,
}
impl InvoiceRow {
    pub const MIN_LEN: usize = 21;
    pub fn from_tmu5(n: u64, t: &Tmu5) -> Self {
        Self {
            n,
            first_token_ms: t.first_token_ms,
            generation_ms: t.generation_ms,
            status: t.status,
            code: t.code,
            usage: t.usage.clone(),
        }
    }
    pub fn bytes_len(&self) -> usize {
        Self::MIN_LEN + 6 * self.usage.len()
    }
    pub fn valid_usage(&self) -> bool {
        valid_usage(&self.usage, self.status)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn chat(
        n: u64,
        input: u32,
        output: u32,
        cached: u32,
        short: u32,
        long: u32,
        first: u32,
        generation: u32,
        status: u8,
        code: u16,
    ) -> Self {
        let ordinary = input
            .checked_sub(cached)
            .and_then(|i| i.checked_sub(short))
            .and_then(|i| i.checked_sub(long))
            .unwrap_or(u32::MAX);
        let usage = [ordinary, cached, short, long, output]
            .into_iter()
            .enumerate()
            .filter(|(_, count)| *count > 0)
            .map(|(line, count)| LineCount {
                line: line as u16,
                count,
            })
            .collect();
        Self {
            n,
            first_token_ms: first,
            generation_ms: generation,
            status,
            code,
            usage,
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn chat_with(
        rates: &Rates,
        n: u64,
        input: u32,
        output: u32,
        cached: u32,
        short: u32,
        long: u32,
        first: u32,
        generation: u32,
        status: u8,
        code: u16,
    ) -> Option<Self> {
        let mut row = Self::chat(
            n, input, output, cached, short, long, first, generation, status, code,
        );
        input
            .checked_sub(cached)?
            .checked_sub(short)?
            .checked_sub(long)?;
        for u in &mut row.usage {
            u.line = rates
                .find(
                    RateKey {
                        kind: u.line as u8,
                        size: 0,
                        variant: 0,
                    },
                    input.into(),
                )?
                .0;
        }
        row.valid_for(rates).then_some(row)
    }
    pub fn request_length(&self, rates: &Rates) -> Option<u64> {
        rates.prepare()?.request_length(self)
    }
    pub fn valid_for(&self, rates: &Rates) -> bool {
        rates.prepare().is_some_and(|p| p.valid_row(self))
    }
    pub fn raw_price(&self, rates: &Rates) -> Option<u128> {
        rates.prepare()?.raw_price(self)
    }
    pub fn due(&self, rates: &Rates) -> Option<u128> {
        rates.prepare()?.due(self)
    }
    pub fn token_totals(&self, rates: &Rates) -> Option<TokenTotals> {
        rates.prepare()?.token_totals(self)
    }
    pub fn entry(&self, rates: &Rates, amount: u128) -> Option<ClosedEntry> {
        let t = self.token_totals(rates)?;
        Some(ClosedEntry {
            status: self.status,
            code: self.code,
            input: t.input,
            cached: t.cached,
            output: t.output,
            write_short: t.write_short,
            write_long: t.write_long,
            first_token_ms: self.first_token_ms,
            generation_ms: self.generation_ms,
            amount,
        })
    }
}
/// A list verified once at the entry point, so a legal large list is not
/// reparsed and revalidated for every individually signed invoice row.
#[derive(Clone, Copy)]
pub struct PreparedRates<'a> {
    rates: &'a Rates,
    method: u64,
}
impl Rates {
    pub fn prepare(&self) -> Option<PreparedRates<'_>> {
        Some(PreparedRates {
            rates: self,
            method: self.method()?,
        })
    }
}
impl PreparedRates<'_> {
    pub fn method(self) -> u64 {
        self.method
    }
    pub fn request_length(self, row: &InvoiceRow) -> Option<u64> {
        if self.method == 7 {
            return Some(1);
        }
        if self.method == 0 {
            return row.usage.iter().try_fold(0u64, |sum, u| {
                let key = self.rates.lines.get(u.line as usize)?.key();
                sum.checked_add(if key.is_input() && key.is_token() {
                    u.count.into()
                } else {
                    0
                })
            });
        }
        // A media method can sell input (e.g. transcribed seconds or
        // characters spoken). A result line in the method's unit takes
        // precedence; only when absent, use the input lines of that unit.
        let (input, result) =
            row.usage
                .iter()
                .try_fold((0u64, None::<u64>), |(input, result), u| {
                    let key = self.rates.lines.get(u.line as usize)?.key();
                    if key.unit() != self.method {
                        Some((input, result))
                    } else if key.is_result() {
                        Some((
                            input,
                            Some(result.unwrap_or(0).checked_add(u.count.into())?),
                        ))
                    } else if key.is_input() {
                        Some((input.checked_add(u.count.into())?, result))
                    } else {
                        Some((input, result))
                    }
                })?;
        Some(result.unwrap_or(input))
    }
    pub fn valid_row(self, row: &InvoiceRow) -> bool {
        if !row.valid_usage() {
            return false;
        }
        let Some(length) = self.request_length(row) else {
            return false;
        };
        row.usage.iter().all(|u| {
            self.rates.lines.get(u.line as usize).is_some_and(|l| {
                self.rates
                    .find(l.key(), length)
                    .is_some_and(|(i, _)| i == u.line)
            })
        })
    }
    pub fn valid_list(self, list: &InvoiceList) -> bool {
        list.valid_numbers()
            && list.report_fits(self.rates)
            && list.rows.iter().all(|r| self.valid_row(r))
    }
    pub fn raw_price(self, row: &InvoiceRow) -> Option<u128> {
        if !self.valid_row(row) {
            return None;
        }
        row.usage.iter().try_fold(0u128, |sum, u| {
            sum.checked_add(
                u128::from(u.count) * u128::from(self.rates.lines.get(u.line as usize)?.price),
            )
        })
    }
    pub fn due(self, row: &InvoiceRow) -> Option<u128> {
        Some(self.raw_price(row)? / PRICE_UNIT_TOKENS)
    }
    pub fn token_totals(self, row: &InvoiceRow) -> Option<TokenTotals> {
        if !self.valid_row(row) {
            return None;
        }
        let mut t = TokenTotals::default();
        for u in &row.usage {
            let k = self.rates.lines.get(u.line as usize)?.key();
            let n = u64::from(u.count);
            if k.is_token() {
                if k.is_input() {
                    t.input = t.input.checked_add(n)?;
                } else {
                    t.output = t.output.checked_add(n)?;
                }
                match k.kind {
                    1 | 7 | 9 | 11 => t.cached = t.cached.checked_add(n)?,
                    2 => t.write_short = t.write_short.checked_add(n)?,
                    3 => t.write_long = t.write_long.checked_add(n)?,
                    _ => {}
                }
            }
        }
        Some(t)
    }
}
impl Encode for InvoiceRow {
    fn encode(&self, out: &mut Vec<u8>) {
        self.n.encode(out);
        out.extend_from_slice(&self.first_token_ms.to_be_bytes());
        out.extend_from_slice(&self.generation_ms.to_be_bytes());
        out.push(self.status);
        out.extend_from_slice(&self.code.to_be_bytes());
        encode_usage(&self.usage, out);
    }
}
impl Decode for InvoiceRow {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            n: r.get()?,
            first_token_ms: u32::from_be_bytes(r.array()?),
            generation_ms: u32::from_be_bytes(r.array()?),
            status: r.get()?,
            code: u16::from_be_bytes(r.array()?),
            usage: decode_usage(r)?,
        })
    }
}

/// G12: a count of 1..=1024, then rows in their original signed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceList {
    pub rows: Vec<InvoiceRow>,
}
impl InvoiceList {
    pub const MAX_ROWS: usize = 1024;
    pub const MAX_LEN: usize = MAX_MESSAGE_BODY;

    pub fn bytes_len(&self) -> usize {
        2 + self.rows.iter().map(InvoiceRow::bytes_len).sum::<usize>()
    }
    pub fn report_fits(&self, rates: &Rates) -> bool {
        let n = self.bytes_len();
        4 + 113 + n + 64 + 120 <= MAX_MESSAGE_BODY
            && 4 + 32 + 16 + 4 + n + 64 + rates.bytes_len() + 32 <= MAX_MESSAGE_BODY
    }
    pub fn valid_for(&self, rates: &Rates) -> bool {
        rates.prepare().is_some_and(|p| p.valid_list(self))
    }

    /// S2 list-local bounds: all numbers must be positive, distinct and
    /// fit one replay window (no row can displace another row of the list).
    /// The Stream also stages against its existing persisted replay window.
    pub fn valid_numbers(&self) -> bool {
        if !(1..=Self::MAX_ROWS).contains(&self.rows.len()) {
            return false;
        }
        let min = self.rows.iter().map(|r| r.n).min().expect("nonempty list");
        if min == 0 {
            return false;
        }
        let mut seen = [0u8; crate::WINDOW_BYTES];
        for row in &self.rows {
            let offset = row.n - min;
            if offset >= crate::WINDOW {
                return false;
            }
            let byte = &mut seen[(offset / 8) as usize];
            let bit = 1u8 << (offset % 8);
            if *byte & bit != 0 {
                return false;
            }
            *byte |= bit;
        }
        true
    }

    /// S3/B6: distribute the reported seller payment, then the attached
    /// commission, in signature order. Refuse totals above the actual dues
    /// or the sum of the per-row commission ceilings.
    pub fn allocate(
        &self,
        rates: &Rates,
        commission_bp: u32,
        amount: u128,
        commission: u128,
    ) -> Option<Vec<(u128, u128)>> {
        let prepared = rates.prepare()?;
        if !prepared.valid_list(self) || commission_bp > 10_000 {
            return None;
        }
        let mut pay_left = amount;
        let mut commission_left = commission;
        let mut allocated = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let pay = prepared.due(row)?.min(pay_left);
            pay_left = pay_left.checked_sub(pay)?;
            let cut = crate::economics::commission_for(pay, commission_bp).min(commission_left);
            commission_left = commission_left.checked_sub(cut)?;
            allocated.push((pay, cut));
        }
        if pay_left != 0 || commission_left != 0 {
            return None;
        }
        Some(allocated)
    }
}
impl Encode for InvoiceList {
    fn encode(&self, out: &mut Vec<u8>) {
        u16::try_from(self.rows.len())
            .expect("invoice count width")
            .encode(out);
        for row in &self.rows {
            row.encode(out);
        }
    }
}
impl Decode for InvoiceList {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode_rows(r, false)
    }
}
impl InvoiceList {
    fn decode_rows(r: &mut Reader<'_>, allow_empty: bool) -> Result<Self, DecodeError> {
        let count = usize::from(r.get::<u16>()?);
        if (!allow_empty && count == 0) || count > Self::MAX_ROWS {
            return Err(DecodeError::Invalid);
        }
        if r.remaining() < count * InvoiceRow::MIN_LEN {
            return Err(DecodeError::Truncated);
        }
        let start = r.position();
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            rows.push(r.get()?);
            if r.position() - start + 2 > Self::MAX_LEN {
                return Err(DecodeError::Invalid);
            }
        }
        Ok(Self { rows })
    }
}

/// G4: the sole signed preimage of a seller invoice. The list is committed
/// exactly as G12 encodes it, including count and row order.
pub fn invoice_preimage(stream: &Address, model_hash: &Hash, list: &InvoiceList) -> Vec<u8> {
    let mut out = b"tee-market/v1/invoice\0".to_vec();
    out.extend_from_slice(&stream.0);
    out.extend_from_slice(model_hash);
    list.encode(&mut out);
    out
}

pub fn invoice_digest(stream: &Address, model_hash: &Hash, list: &InvoiceList) -> Hash {
    let preimage = invoice_preimage(stream, model_hash, list);
    #[cfg(target_arch = "wasm32")]
    {
        avm_contract_sdk::crypto::sha256(&preimage)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use sha2::{Digest, Sha256};
        Sha256::digest(preimage).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceArgs {
    pub registration: Registration,
    pub list: InvoiceList,
    pub signature: Signature,
}
record!(InvoiceArgs {
    registration,
    list,
    signature
});
/// Fresh Stream #342: ordinary invoice bytes remain unchanged; a final invoice
/// appends exactly one byte 1. Empty lists are accepted only in this wrapper,
/// not in the Book's reported rows or the historical InvoiceArgs decoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamInvoice {
    pub invoice: InvoiceArgs,
    pub last: bool,
}
impl Encode for StreamInvoice {
    fn encode(&self, out: &mut Vec<u8>) {
        self.invoice.encode(out);
        if self.last {
            1u8.encode(out);
        }
    }
}
impl Decode for StreamInvoice {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let invoice = InvoiceArgs {
            registration: r.get()?,
            list: InvoiceList::decode_rows(r, true)?,
            signature: r.get()?,
        };
        let last = match r.remaining() {
            0 => false,
            1 if r.get::<u8>()? == 1 => true,
            _ => return Err(DecodeError::Invalid),
        };
        Ok(Self { invoice, last })
    }
}
/// A final declaration is signed in a separate domain. Neither an ordinary
/// invoice nor its signature can be reinterpreted as a final declaration.
pub fn stream_invoice_preimage(
    stream: &Address,
    model_hash: &Hash,
    list: &InvoiceList,
    last: bool,
) -> Vec<u8> {
    if !last {
        return invoice_preimage(stream, model_hash, list);
    }
    let mut out = b"tee-market/v1/invoice-last\0".to_vec();
    out.extend_from_slice(&stream.0);
    out.extend_from_slice(model_hash);
    list.encode(&mut out);
    out
}
pub fn stream_invoice_digest(
    stream: &Address,
    model_hash: &Hash,
    list: &InvoiceList,
    last: bool,
) -> Hash {
    let preimage = stream_invoice_preimage(stream, model_hash, list, last);
    #[cfg(target_arch = "wasm32")]
    {
        avm_contract_sdk::crypto::sha256(&preimage)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use sha2::{Digest, Sha256};
        Sha256::digest(preimage).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalArgs {
    pub n: u64,
    pub cert: Certificate,
}
record!(RefusalArgs { n, cert });
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedArgs {
    pub report_hash: Hash,
    pub amount: u128,
    pub commission_bp: u32,
    pub list: InvoiceList,
    pub seller_wallet: Address,
    pub rates: Rates,
    pub provider_id: Hash,
}
record!(ClosedArgs {
    report_hash,
    amount,
    commission_bp,
    list,
    seller_wallet,
    rates,
    provider_id
});
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub rates: Rates,
    pub provider: Vec<u8>,
    pub text: Vec<u8>,
}
impl Offer {
    pub fn valid_text(&self) -> bool {
        self.rates.text_sha256 == hash(&self.text)
    }
}
fn read_provider(r: &mut Reader<'_>, short: bool) -> Result<Vec<u8>, DecodeError> {
    let len = if short {
        usize::from(r.get::<u8>()?)
    } else {
        r.get::<u32>()? as usize
    };
    let p = r.bytes(len)?;
    if !canonical_endpoint(p) {
        return Err(DecodeError::Invalid);
    }
    Ok(p.to_vec())
}
impl Encode for Offer {
    fn encode(&self, out: &mut Vec<u8>) {
        self.rates.encode(out);
        self.provider.encode(out);
        self.text.encode(out);
    }
}
impl Decode for Offer {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            rates: r.get()?,
            provider: read_provider(r, false)?,
            text: {
                let n = r.get::<u32>()? as usize;
                if n > MAX_MESSAGE_BODY {
                    return Err(DecodeError::Invalid);
                };
                r.bytes(n)?.to_vec()
            },
        })
    }
}
fn mask(r: &mut Reader<'_>, allowed: u8) -> Result<u8, DecodeError> {
    if r.is_empty() {
        return Ok(0);
    }
    let version = r.get::<u8>()?;
    let m = r.get::<u8>()?;
    if version != 1 || m == 0 || m & !allowed != 0 {
        return Err(DecodeError::Invalid);
    }
    Ok(m)
}
fn write_mask(out: &mut Vec<u8>, m: u8) {
    if m != 0 {
        out.extend_from_slice(&[1, m]);
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SellArgs {
    pub wallet_pubkey: PublicKey,
    pub registration: Registration,
    pub offer: Offer,
    pub signed_at: u64,
    pub boost_previous_signed_at: u64,
    pub boost_through: u64,
    pub add_slots: u32,
    pub slot_backing: u128,
    pub expires_at: u64,
    pub offer_sig: Signature,
    pub protected: Option<ProtectedSell>,
}
impl Encode for SellArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.wallet_pubkey.encode(out);
        self.registration.encode(out);
        self.offer.encode(out);
        self.add_slots.encode(out);
        self.slot_backing.encode(out);
        self.expires_at.encode(out);
        self.boost_previous_signed_at.encode(out);
        self.boost_through.encode(out);
        self.signed_at.encode(out);
        self.offer_sig.encode(out);
        if let Some(p) = &self.protected {
            write_mask(out, 1);
            p.protected.encode(out);
            p.evidence.encode(out);
        }
    }
}
impl Decode for SellArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            wallet_pubkey: r.get()?,
            registration: r.get()?,
            offer: r.get()?,
            add_slots: r.get()?,
            slot_backing: r.get()?,
            expires_at: r.get()?,
            boost_previous_signed_at: r.get()?,
            boost_through: r.get()?,
            signed_at: r.get()?,
            offer_sig: r.get()?,
            protected: if mask(r, 1)? == 1 {
                let protected = r.get()?;
                let len = r.get::<u32>()? as usize;
                Some(ProtectedSell {
                    protected,
                    evidence: r.bytes(len)?.to_vec(),
                })
            } else {
                None
            },
        })
    }
}
impl SellArgs {
    pub fn preimage(&self, book: &Address) -> Option<Vec<u8>> {
        if self.protected.is_some() {
            return crate::protected_offer_preimage(self, book);
        }
        crate::offer_preimage_with_boost(
            book,
            &self.wallet_pubkey,
            &self.offer,
            self.expires_at,
            self.add_slots,
            self.slot_backing,
            self.boost_previous_signed_at,
            self.boost_through,
            self.signed_at,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderArgs {
    pub seller_wallet: Address,
    pub provider: Vec<u8>,
    pub buyer_pubkey: PublicKey,
    pub buyer_box_pubkey: PublicKey,
    pub rates: Rates,
    pub protected: Option<Protected>,
    pub covered: Option<CoveredOrder>,
}
impl Encode for OrderArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.seller_wallet.encode(out);
        self.provider.encode(out);
        self.buyer_pubkey.encode(out);
        self.buyer_box_pubkey.encode(out);
        self.rates.encode(out);
        write_mask(
            out,
            u8::from(self.protected.is_some()) | u8::from(self.covered.is_some()) << 1,
        );
        if let Some(p) = &self.protected {
            p.encode(out);
        }
        if let Some(c) = &self.covered {
            c.encode(out);
        }
    }
}
impl Decode for OrderArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let seller_wallet = r.get()?;
        if r.get::<u32>()? != 32 {
            return Err(DecodeError::Invalid);
        }
        let provider = r.bytes(32)?.to_vec();
        let buyer_pubkey = r.get()?;
        let buyer_box_pubkey = r.get()?;
        let rates = r.get()?;
        let m = mask(r, 3)?;
        Ok(Self {
            seller_wallet,
            provider,
            buyer_pubkey,
            buyer_box_pubkey,
            rates,
            protected: if m & 1 != 0 { Some(r.get()?) } else { None },
            covered: if m & 2 != 0 { Some(r.get()?) } else { None },
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seller {
    pub wallet: Address,
    pub miner_pubkey: PublicKey,
    pub tls_spki_sha256: Hash,
    pub rates: Rates,
    pub provider: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamTerms {
    pub model_hash: Hash,
    pub model_name: ModelName,
    pub flags: u64,
    pub buyer_wallet: Address,
    pub buyer_pubkey: PublicKey,
    pub buyer_box_pubkey: PublicKey,
    pub seller: Seller,
    pub commission_bp: u32,
    pub deal_money: u128,
    pub handover_backing: u128,
    pub protected: Option<Protected>,
    pub covered: Option<CoveredTerms>,
}
impl StreamTerms {
    pub fn encode_base(&self, out: &mut Vec<u8>, short: bool) {
        self.model_hash.encode(out);
        self.model_name.encode(out);
        self.buyer_wallet.encode(out);
        self.buyer_pubkey.encode(out);
        self.buyer_box_pubkey.encode(out);
        self.seller.wallet.encode(out);
        self.seller.miner_pubkey.encode(out);
        self.seller.tls_spki_sha256.encode(out);
        self.seller.rates.encode(out);
        if short {
            out.push(self.seller.provider.len() as u8);
            out.extend_from_slice(&self.seller.provider);
        } else {
            self.seller.provider.encode(out);
        }
        self.commission_bp.encode(out);
        self.deal_money.encode(out);
        self.handover_backing.encode(out);
    }
    pub fn decode_base(r: &mut Reader<'_>, short: bool) -> Result<Self, DecodeError> {
        let mut terms = Self {
            model_hash: r.get()?,
            model_name: r.get()?,
            flags: 0,
            buyer_wallet: r.get()?,
            buyer_pubkey: r.get()?,
            buyer_box_pubkey: r.get()?,
            seller: Seller {
                wallet: r.get()?,
                miner_pubkey: r.get()?,
                tls_spki_sha256: r.get()?,
                rates: r.get()?,
                provider: read_provider(r, short)?,
            },
            commission_bp: r.get()?,
            deal_money: r.get()?,
            handover_backing: r.get()?,
            protected: None,
            covered: None,
        };
        terms.flags = terms.seller.rates.method().ok_or(DecodeError::Invalid)?;
        Ok(terms)
    }
    pub fn extension_mask(&self) -> u8 {
        u8::from(self.protected.is_some()) | u8::from(self.covered.is_some()) << 1
    }
    pub fn encode_extension_fields(&self, out: &mut Vec<u8>) {
        if let Some(p) = &self.protected {
            p.encode(out);
        }
        if let Some(c) = &self.covered {
            c.encode(out);
        }
    }
    pub fn decode_extension_fields(
        &mut self,
        r: &mut Reader<'_>,
        m: u8,
    ) -> Result<(), DecodeError> {
        if m & 1 != 0 {
            self.protected = Some(r.get()?);
        }
        if m & 2 != 0 {
            self.covered = Some(r.get()?);
        }
        Ok(())
    }
}
impl Encode for StreamTerms {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_base(out, true);
        write_mask(out, self.extension_mask());
        self.encode_extension_fields(out);
    }
}
impl Decode for StreamTerms {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut terms = Self::decode_base(r, true)?;
        let m = mask(r, 3)?;
        terms.decode_extension_fields(r, m)?;
        Ok(terms)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimArgs {
    pub counter: u64,
    pub terms: StreamTerms,
}
impl Encode for ReclaimArgs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.counter.encode(out);
        self.terms.encode_base(out, false);
        write_mask(out, self.terms.extension_mask());
        self.terms.encode_extension_fields(out);
    }
}
impl Decode for ReclaimArgs {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let counter = r.get()?;
        let mut terms = StreamTerms::decode_base(r, false)?;
        let m = mask(r, 3)?;
        terms.decode_extension_fields(r, m)?;
        Ok(Self { counter, terms })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    fn row(
        up_to: u32,
        input: u64,
        cached: u64,
        write_short: u64,
        write_long: u64,
        output: u64,
    ) -> RateRow {
        RateRow {
            up_to,
            prices: Prices {
                input,
                cached,
                write_short,
                write_long,
                output,
            },
        }
    }
    fn key(kind: u8, size: u8, variant: u8) -> RateKey {
        RateKey {
            kind,
            size,
            variant,
        }
    }
    #[test]
    fn approved_wire_and_row_boundaries() {
        let mut rows = Vec::new();
        for n in 1..=4 {
            rows.push(row(10 * n, 5 * u64::from(n), 1, 7, 9, 10));
            let rates = Rates::from_chat(rows.clone());
            let wire = rates.to_bytes();
            assert_eq!(wire.len(), 34 + 75 * n as usize);
            assert_eq!(&wire[..32], &hash(&[]));
            assert_eq!(&wire[32..34], &(5 * n as u16).to_be_bytes());
            assert_eq!(Rates::from_bytes(&wire), Ok(rates.clone()));
            assert_eq!(rates.find(key(0, 0, 0), 10).unwrap().1.up_to, 10);
            if n > 1 {
                assert_eq!(rates.find(key(0, 0, 0), 11).unwrap().1.up_to, 20)
            }
            assert_eq!(rates.find(key(4, 0, 0), u64::MAX).unwrap().1.up_to, 10 * n);
        }
        for bad in [
            Rates::from_chat(vec![]),
            Rates::from_chat(vec![row(1, 1, 2, 7, 9, 10)]),
            Rates::from_chat(vec![row(2, 5, 1, 7, 9, 10), row(2, 5, 1, 7, 9, 10)]),
        ] {
            assert!(Rates::from_bytes(&bad.to_bytes()).is_err());
        }
        assert!(Rates::from_bytes(&[0, 0, 7, 8, 0, 0, 168, 192, 1]).is_err());
    }
    #[test]
    fn one_million_token_deposit_is_maximum_line_and_not_usage_cap() {
        for tier in 0..3 {
            let mut r = Rates::from_chat(vec![
                row(2, 2, 1, 3, 4, 5),
                row(4, 5, 1, 6, 7, 2),
                row(7, 3, 1, 4, 8, 3),
            ]);
            r.lines[9 + tier].price = 31;
            for output_max in 0..=8 {
                assert_eq!(r.reserve(Some(output_max)), Some(31));
            }
        }
        let r = Rates::from_chat(vec![row(
            u32::MAX,
            1_000_000,
            1_000_000,
            1_000_000,
            1_000_000,
            1_000_000,
        )]);
        assert_eq!(r.reserve(None), Some(1_000_000));
        assert_eq!(
            InvoiceRow::chat(1, 2_000_000, 1, 0, 0, 0, 1, 1, 1, 200).due(&r),
            Some(2_000_001)
        );
    }
    #[test]
    fn disjoint_usage_and_zero_write_arithmetic() {
        let r = Rates::from_chat(vec![row(1000, 1234567, 214000, 1234567, 1234567, 9999999)]);
        for i in [0u64, 1, 100, 1000] {
            for c in [0, i] {
                for o in [0u64, 1, 50] {
                    let expected = (u128::from(i - c) * 1234567
                        + u128::from(c) * 214000
                        + u128::from(o) * 9999999)
                        / PRICE_UNIT_TOKENS;
                    assert_eq!(r.amount(i, c, 0, 0, o), Some(expected));
                }
            }
        }
        let r = Rates::from_chat(vec![row(
            100, 2_000_000, 1_000_000, 3_000_000, 5_000_000, 4_000_000,
        )]);
        assert_eq!(r.amount(12, 4, 3, 4, 2), Some(43));
        assert_eq!(r.amount(10, 4, 3, 4, 2), None);
        let extreme = Rates::from_chat(vec![row(
            u32::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
        )]);
        assert_eq!(extreme.amount(u64::MAX, 0, 0, 0, u64::MAX), None);
    }
    #[test]
    fn tmu5_keeps_exact_offsets_and_rejects_bad_usage() {
        let usage = vec![
            LineCount { line: 0, count: 1 },
            LineCount { line: 1, count: 4 },
            LineCount { line: 2, count: 3 },
            LineCount { line: 3, count: 4 },
            LineCount { line: 4, count: 7 },
        ];
        let t = Tmu5 {
            miner_pubkey: [1; 32],
            context: [2; 32],
            model_hash: [3; 32],
            first_token_ms: 15,
            generation_ms: 30,
            status: 1,
            code: 200,
            usage,
        };
        let p = t.preimage();
        assert_eq!(p.len(), 143);
        assert_eq!(&p[..4], b"TMU5");
        assert_eq!(&p[100..113], &[0, 0, 0, 15, 0, 0, 0, 30, 1, 0, 200, 0, 5]);
        assert_eq!(Tmu5::parse(&p), Some(t.clone()));
        let mut wrong = t.clone();
        wrong.usage[1].line = 0;
        assert!(Tmu5::parse(&wrong.preimage()).is_none());
        wrong = t.clone();
        wrong.status = 4;
        assert!(Tmu5::parse(&wrong.preimage()).is_none());
        let mut c = p;
        c.extend_from_slice(&[0; 64]);
        assert_eq!(Certificate(c).fields(), Some(t));
    }
    #[test]
    fn matching_wildcard_dimensions_and_distinct_methods() {
        let line = |kind, size, variant, price| RateLine {
            kind,
            size,
            variant,
            up_to: u32::MAX,
            price,
        };
        let rates = Rates {
            text_sha256: hash(&[]),
            lines: vec![
                line(16, 0, 0, 1),
                line(17, 0, 0, 2),
                line(17, 3, 0, 3),
                line(17, 3, 1, 4),
                line(17, 7, 0, 5),
            ],
        };
        assert_eq!(rates.method(), Some(2));
        assert_eq!(rates.find(key(17, 3, 1), 4).unwrap().1.price, 4);
        assert_eq!(rates.find(key(17, 3, 2), 4).unwrap().1.price, 3);
        assert_eq!(rates.find(key(17, 7, 1), 4).unwrap().1.price, 5);
        assert_eq!(rates.find(key(17, 8, 2), 4).unwrap().1.price, 2);
        let specific = Rates {
            text_sha256: hash(&[]),
            lines: vec![line(17, 3, 0, 5)],
        };
        assert!(specific.find(key(17, 0, 0), 4).is_none());
        assert_eq!(specific.reserve(None), Some(0));
        let mixed = Rates {
            text_sha256: hash(&[]),
            lines: vec![line(4, 0, 0, 1), line(17, 3, 0, 1)],
        };
        assert_eq!(mixed.method(), None);
        let mut zero = mixed.clone();
        zero.lines[1].price = 0;
        assert_eq!(zero.method(), Some(0));
        zero.lines[0].price = 0;
        assert_eq!(zero.method(), Some(0));
        let req = Rates {
            text_sha256: hash(&[]),
            lines: vec![line(24, 0, 0, 1)],
        };
        assert_eq!(req.method(), Some(7));
        let row = InvoiceRow {
            n: 1,
            first_token_ms: 0,
            generation_ms: 0,
            status: 1,
            code: 200,
            usage: vec![LineCount { line: 0, count: 1 }],
        };
        assert_eq!(row.request_length(&req), Some(1));
        assert_eq!(row.token_totals(&req), Some(TokenTotals::default()));
    }
    #[test]
    fn all_five_prices_accumulate_before_rounding() {
        for (p, c, expected) in [
            ([3, 1, 3, 3, 7], [1_000_001, 500_000, 0, 0, 1], 2),
            (
                [u64::MAX; 5],
                [
                    4_294_967_295,
                    1_000_000_000,
                    1_000_000_000,
                    1_000_000_000,
                    4_294_967_295,
                ],
                158_456_324_991_635_187_031_078,
            ),
        ] {
            let [i, ca, s, l, o] = p;
            let r = Rates::from_chat(vec![row(u32::MAX, i, ca, s, l, o)]);
            let [i, ca, s, l, o] = c;
            assert_eq!(r.amount(i, ca, s, l, o), Some(expected));
        }
    }
    #[test]
    fn independent_certificate_bytes_preserve_write_counts_and_refusals() {
        let base = InvoiceRow::chat(1, 1200, 800, 200, 300, 100, 123, 456, 1, 200);
        for (status, code) in [(1, 200), (3, 403), (4, 429), (5, 502)] {
            let usage = if status == 1 {
                base.usage.clone()
            } else {
                vec![]
            };
            let t = Tmu5 {
                miner_pubkey: [0x41; 32],
                context: [0x52; 32],
                model_hash: [0x53; 32],
                first_token_ms: 123,
                generation_ms: 456,
                status,
                code,
                usage: usage.clone(),
            };
            let wire = t.preimage();
            assert_eq!(Tmu5::parse(&wire), Some(t));
            assert_eq!(&wire[4..36], &[0x41; 32]);
            assert_eq!(&wire[36..68], &[0x52; 32]);
            assert_eq!(&wire[68..100], &[0x53; 32]);
            assert_eq!(&wire[100..108], &[0, 0, 0, 123, 0, 0, 1, 200]);
            assert_eq!(wire[108], status);
            assert_eq!(&wire[109..111], &code.to_be_bytes());
            assert_eq!(wire.len(), 113 + usage.len() * 6);
            if status == 1 {
                assert_eq!(&wire[125..137], &[0, 2, 0, 0, 1, 44, 0, 3, 0, 0, 0, 100]);
            }
        }
    }
}

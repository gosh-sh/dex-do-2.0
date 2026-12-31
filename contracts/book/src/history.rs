//! Borrowed BK10/BK11/BK12 hourly window. Only current changed keys are patched;
//! a rollover moves at most one current bucket and discards an expired prefix.
use alloc::vec::Vec;
use common::Result;
use tee_market_api::{
    book, codec::Fixed, status, BookBoosts, Decode, Encode, HourTotals, KeyTotal, RateKey, Rates,
    SellerClass, MAX_PRICE_KEYS,
};

#[derive(Clone, Copy)]
struct Totals<'a>(&'a [u8]);
impl<'a> Totals<'a> {
    fn n(self) -> u64 {
        u64::read(self.0)
    }
    fn k(self) -> u128 {
        u128::read(&self.0[8..])
    }
    fn length(self) -> u128 {
        u128::read(&self.0[24..])
    }
    fn class(self) -> SellerClass {
        SellerClass::read(&self.0[40..])
    }
    fn count(self) -> usize {
        usize::from(u16::read(&self.0[105..]))
    }
    fn row(self, i: usize) -> &'a [u8] {
        let at = HourTotals::FIXED_LEN + i * HourTotals::KEY_LEN;
        &self.0[at..at + HourTotals::KEY_LEN]
    }
    fn key(self, i: usize) -> RateKey {
        let r = self.row(i);
        RateKey {
            kind: r[0],
            size: r[1],
            variant: r[2],
        }
    }
    fn entry(self, i: usize) -> KeyTotal {
        let r = self.row(i);
        KeyTotal {
            key: self.key(i),
            count: u64::read(&r[3..]),
            paid: u128::read(&r[11..]),
        }
    }
    fn lower(self, key: RateKey) -> usize {
        let (mut lo, mut hi) = (0, self.count());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key(mid) < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
}

#[derive(Clone)]
pub(crate) struct History<'a> {
    raw: &'a [u8],
    layout: book::BoostsLayout,
    hour: u64,
}
impl<'a> History<'a> {
    pub fn open(raw: &'a [u8], hour: u64) -> Result<Self> {
        let layout = book::boosts_layout(raw).map_err(|_| status::MALFORMED)?;
        let hour = hour.max(layout.hour);
        let history = Self { raw, layout, hour };
        // Validate the fixed-value invariant without touching the key payload.
        let empty_invalid = |t: Totals<'_>| t.count() == 0 && t.k() != 0;
        if empty_invalid(history.current())
            || history
                .layout
                .buckets
                .iter()
                .any(|&(_, start, end)| empty_invalid(Totals(&raw[start + 8..end])))
            || (!history.layout.lazy
                && empty_invalid(Totals(
                    &raw[history.layout.snapshot_start..history.layout.payload_end],
                )))
        {
            return Err(status::MALFORMED);
        }
        if hour > history.layout.hour {
            history.validate_rollover()?;
        }
        Ok(history)
    }
    fn current(&self) -> Totals<'a> {
        Totals(&self.raw[self.layout.current_start..self.layout.current_end])
    }
    /// Legacy BK10 stored a material snapshot alongside its closed buckets.
    /// A new indexed order may discard it only if the exact same snapshot
    /// derives from those retained buckets. Fresh BK12 never enters here.
    pub fn ensure_promotion(&self) -> Result<()> {
        if self.layout.lazy {
            return Ok(());
        }
        let derived =
            BookBoosts::from_lazy_bytes(&self.raw[book::BOOSTS..self.layout.snapshot_start])
                .map_err(|_| status::MALFORMED)?
                .snapshot;
        let old =
            HourTotals::from_bytes(&self.raw[self.layout.snapshot_start..self.layout.payload_end])
                .map_err(|_| status::MALFORMED)?;
        if old != derived {
            return Err(status::NOT_READY);
        }
        Ok(())
    }

    pub fn delta(&self) -> BookBoosts {
        BookBoosts {
            first_paid: self.layout.first_paid,
            hour: self.hour,
            ..BookBoosts::default()
        }
    }
    fn closed(&self) -> Vec<Totals<'a>> {
        if !self.layout.lazy && self.hour == self.layout.hour {
            return alloc::vec![Totals(
                &self.raw[self.layout.snapshot_start..self.layout.payload_end]
            )];
        }
        let mut totals: Vec<_> = self
            .layout
            .buckets
            .iter()
            .filter(|(hour, _, _)| self.hour - *hour <= 24)
            .map(|&(_, start, end)| Totals(&self.raw[start + 8..end]))
            .collect();
        if self.hour > self.layout.hour
            && self.hour - self.layout.hour <= 24
            && self.current().k() > 0
        {
            totals.push(self.current());
        }
        totals
    }
    /// The original rollover checked all scalar and per-key sums. The
    /// common bounded-count case proves per-key counts without a scan:
    /// at most one u32 count for a key per positively paid request. Above
    /// that bound retain the exact checked aggregation fallback.
    fn validate_rollover(&self) -> Result<()> {
        let closed = self.closed();
        let (mut n, mut k, mut length) = (0u64, 0u128, 0u128);
        for t in &closed {
            n = n.checked_add(t.n()).ok_or(status::MALFORMED)?;
            k = k.checked_add(t.k()).ok_or(status::MALFORMED)?;
            length = length.checked_add(t.length()).ok_or(status::MALFORMED)?;
        }
        if n > u64::MAX / u64::from(u32::MAX) {
            let mut keys = alloc::collections::BTreeMap::<RateKey, (u64, u128)>::new();
            for t in closed {
                for i in 0..t.count() {
                    let e = t.entry(i);
                    let v = keys.entry(e.key).or_default();
                    v.0 = v.0.checked_add(e.count).ok_or(status::MALFORMED)?;
                    v.1 = v.1.checked_add(e.paid).ok_or(status::MALFORMED)?;
                }
            }
        }
        Ok(())
    }
    pub fn class(&self) -> SellerClass {
        self.closed()
            .into_iter()
            .fold(SellerClass::Empty, |c, t| c.union(t.class()))
    }
    pub fn eligible(&self, rates: &Rates) -> bool {
        self.eligible_checked(rates).unwrap_or(false)
    }
    fn eligible_checked(&self, rates: &Rates) -> Option<bool> {
        if self.layout.first_paid.is_none_or(|h| self.hour <= h) || rates.method().is_none() {
            return Some(false);
        }
        let closed = self.closed();
        let (mut n, mut length, mut total_k) = (0u64, 0u128, 0u128);
        for t in &closed {
            n = n.checked_add(t.n())?;
            length = length.checked_add(t.length())?;
            total_k = total_k.checked_add(t.k())?;
        }
        if n == 0 || total_k == 0 {
            return Some(false);
        }
        let mean = u64::try_from(length / u128::from(n)).unwrap_or(u64::MAX);
        let req = RateKey {
            kind: 24,
            size: 0,
            variant: 0,
        };
        let request_price = rates.find(req, mean).map(|(_, l)| l.price);
        // Skip entire irrelevant kind ranges, while retaining wildcard and
        // token input/result fallback exactly as Rates::find defines them.
        let mut possible = [false; 26];
        for l in &rates.lines {
            possible[l.kind as usize] = true;
        }
        for kind in 0..=14u8 {
            let k = RateKey {
                kind,
                size: 0,
                variant: 0,
            };
            possible[kind as usize] |= possible[if k.is_input() { 0 } else { 4 }];
        }
        possible[24] = true; // request paid contribution stays in K even absent tariff.
        let mut price_cache = [None::<Option<u64>>; MAX_PRICE_KEYS];
        let (mut f, mut k, mut matched) = (0u128, 0u128, false);
        for t in closed {
            let mut kind = 0usize;
            while kind < possible.len() {
                if !possible[kind] {
                    kind += 1;
                    continue;
                }
                let begin = kind;
                while kind < possible.len() && possible[kind] {
                    kind += 1;
                }
                let start = t.lower(RateKey {
                    kind: begin as u8,
                    size: 0,
                    variant: 0,
                });
                let end = t.lower(RateKey {
                    kind: kind as u8,
                    size: 0,
                    variant: 0,
                });
                for i in start..end {
                    let e = t.entry(i);
                    if e.key == req {
                        k = k.checked_add(e.paid)?;
                        matched |= e.count != 0 && request_price.is_some();
                        continue;
                    }
                    let index = key_index(e.key)?;
                    let price = *price_cache[index]
                        .get_or_insert_with(|| rates.find(e.key, mean).map(|(_, l)| l.price));
                    if let Some(price) = price {
                        matched |= e.count != 0;
                        f = f.checked_add(u128::from(e.count) * u128::from(price))?;
                        k = k.checked_add(e.paid)?;
                    }
                }
            }
        }
        if let Some(price) = request_price {
            f = f.checked_add(u128::from(n) * u128::from(price))?;
        }
        Some(matched && k > 0 && (f / 3, 2 * (f % 3)) < (k / 2, 3 * (k % 2)))
    }
    pub fn edits(&self, delta: &BookBoosts, indexed: bool) -> Result<Edit> {
        let l = &self.layout;
        let mut e = Edit {
            header_len: l.end,
            patches: Vec::new(),
            lazy: l.lazy,
        };
        let mut prefix = Vec::new();
        delta.first_paid.encode(&mut prefix);
        self.hour.encode(&mut prefix);
        if self.hour == l.hour {
            e.replace_if_changed(
                self.raw,
                book::BOOSTS,
                l.current_start - book::BOOSTS,
                &prefix,
            );
            let old = self.current();
            if delta.current.n != 0 || delta.current.k != 0 || !delta.current.keys.is_empty() {
                let mut count = old.count();
                let mut changes = Vec::with_capacity(delta.current.keys.len());
                for d in &delta.current.keys {
                    let i = old.lower(d.key);
                    let exists = i < old.count() && old.key(i) == d.key;
                    let mut v = *d;
                    if exists {
                        let previous = old.entry(i);
                        v.count = v
                            .count
                            .checked_add(previous.count)
                            .ok_or(status::MALFORMED)?;
                        v.paid = v.paid.checked_add(previous.paid).ok_or(status::MALFORMED)?;
                    } else {
                        count += 1;
                    }
                    let at = l.current_start + HourTotals::FIXED_LEN + i * HourTotals::KEY_LEN;
                    changes.push((
                        at,
                        usize::from(exists) * HourTotals::KEY_LEN,
                        entry_bytes(v),
                    ));
                }
                if count > MAX_PRICE_KEYS {
                    return Err(status::MALFORMED);
                }
                let mut head = Vec::with_capacity(HourTotals::FIXED_LEN);
                old.n()
                    .checked_add(delta.current.n)
                    .ok_or(status::MALFORMED)?
                    .encode(&mut head);
                old.k()
                    .checked_add(delta.current.k)
                    .ok_or(status::MALFORMED)?
                    .encode(&mut head);
                old.length()
                    .checked_add(delta.current.effective_length)
                    .ok_or(status::MALFORMED)?
                    .encode(&mut head);
                old.class().union(delta.current.class).encode(&mut head);
                (count as u16).encode(&mut head);
                e.replace_if_changed(self.raw, l.current_start, HourTotals::FIXED_LEN, &head);
                for (offset, old_len, bytes) in changes {
                    e.replace_if_changed(self.raw, offset, old_len, &bytes);
                }
            }
        } else {
            e.lazy = true;
            let keep = l.buckets.partition_point(|(h, _, _)| self.hour - *h > 24);
            let keep_current = self.hour - l.hour <= 24 && self.current().k() > 0;
            delta.current.encode(&mut prefix);
            ((l.buckets.len() - keep + usize::from(keep_current)) as u32).encode(&mut prefix);
            e.replace_if_changed(self.raw, book::BOOSTS, l.prefix_end - book::BOOSTS, &prefix);
            let first = l
                .buckets
                .get(keep)
                .map_or(l.snapshot_start, |(_, start, _)| *start);
            e.replace_if_changed(self.raw, l.prefix_end, first - l.prefix_end, &[]);
            let mut tail = Vec::new();
            if keep_current {
                l.hour.encode(&mut tail);
                tail.extend_from_slice(self.current().0);
            }
            e.replace_if_changed(
                self.raw,
                l.snapshot_start,
                l.payload_end - l.snapshot_start,
                &tail,
            );
        }
        if indexed && !e.lazy {
            e.lazy = true;
            e.replace_if_changed(
                self.raw,
                l.snapshot_start,
                l.payload_end - l.snapshot_start,
                &[],
            );
        }
        let mut new_payload = (l.payload_end - book::BOOSTS) as isize;
        for (_, old, new) in &e.patches {
            new_payload += new.len() as isize - *old as isize;
        }
        let size = usize::try_from(new_payload).map_err(|_| status::FULL)?;
        if size > book::BOOSTS_CAPACITY {
            return Err(status::FULL);
        }
        e.header_len = book::header_len_for_payload(size);
        let padding = e.header_len - book::BOOSTS - size;
        if padding != l.end - l.payload_end {
            e.replace_if_changed(
                self.raw,
                l.payload_end,
                l.end - l.payload_end,
                &alloc::vec![0;padding],
            );
        }
        if size != l.payload_end - book::BOOSTS {
            e.patches.insert(
                0,
                (book::BOOSTS_LEN, 4, (size as u32).to_le_bytes().to_vec()),
            );
        }
        Ok(e)
    }
}
fn entry_bytes(e: KeyTotal) -> Vec<u8> {
    let mut b = Vec::with_capacity(HourTotals::KEY_LEN);
    b.extend_from_slice(&[e.key.kind, e.key.size, e.key.variant]);
    e.count.encode(&mut b);
    e.paid.encode(&mut b);
    b
}
fn key_index(k: RateKey) -> Option<usize> {
    if !k.valid() {
        return None;
    }
    let g = usize::from(k.kind);
    let mut i = g;
    for (kind, extra) in [(14, 98), (15, 23), (17, 98), (18, 98), (22, 98)] {
        if g > kind {
            i += extra;
        }
    }
    i += match k.kind {
        14 | 17 | 18 | 22 => usize::from(k.size) * 11 + usize::from(k.variant),
        15 => usize::from(k.size) * 4 + usize::from(k.variant),
        _ => 0,
    };
    (i < MAX_PRICE_KEYS).then_some(i)
}
#[derive(Clone)]
pub(crate) struct Edit {
    pub header_len: usize,
    pub patches: Vec<(usize, usize, Vec<u8>)>,
    pub lazy: bool,
}
impl Edit {
    fn replace_if_changed(&mut self, raw: &[u8], offset: usize, old_len: usize, new: &[u8]) {
        if raw[offset..offset + old_len] != *new {
            self.patches.push((offset, old_len, new.to_vec()));
        }
    }
    pub fn apply_header(&self, raw: &[u8], control: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len);
        out.extend_from_slice(control);
        let mut at = book::BOOSTS_LEN;
        for (offset, old, new) in &self.patches {
            out.extend_from_slice(&raw[at..*offset]);
            out.extend_from_slice(new);
            at = *offset + *old;
        }
        out.extend_from_slice(&raw[at..book::header_len(raw).expect("validated header")]);
        debug_assert_eq!(out.len(), self.header_len);
        out
    }
}

//! Fresh BK13 referral pair and expiry indexes. Every ordinary operation
//! touches only binary-search rows and at most one expired pair.
use alloc::vec::Vec;
use common::Result;
use tee_market_api::{
    book::{self, ReferralPair, REFERRAL_EXPIRY_LEN as EXPIRY, REFERRAL_PAIR_LEN as PAIR},
    status,
};

#[derive(Clone)]
pub(crate) struct Referrals {
    pub start: usize,
    expiry: usize,
    count: usize,
    footer: bool,
    pub edits: Vec<(usize, usize, Vec<u8>)>,
}
impl Referrals {
    pub fn open(raw: &[u8]) -> Result<Self> {
        let (start, expiry, count) = book::referral_tail(raw).map_err(|_| status::MALFORMED)?;
        Ok(Self {
            start,
            expiry,
            count,
            footer: true,
            edits: Vec::new(),
        })
    }
    pub fn empty(at: usize) -> Self {
        Self {
            start: at,
            expiry: at,
            count: 0,
            footer: false,
            edits: alloc::vec![(at, 0, 0u32.to_le_bytes().to_vec())],
        }
    }
    pub fn delta(&self) -> isize {
        self.edits
            .iter()
            .map(|(_, old, new)| new.len() as isize - *old as isize)
            .sum()
    }
    fn pair(&self, raw: &[u8], i: usize) -> Result<ReferralPair> {
        let at = self.start + i * PAIR;
        ReferralPair::read(raw.get(at..at + PAIR).ok_or(status::MALFORMED)?)
            .map_err(|_| status::MALFORMED)
    }
    fn lower_key(&self, raw: &[u8], key: &[u8; 32]) -> usize {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.start + mid * PAIR;
            if &raw[at..at + 32] < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
    pub fn find(&self, raw: &[u8], key: &[u8; 32]) -> Result<Option<(usize, ReferralPair)>> {
        let i = self.lower_key(raw, key);
        if i == self.count {
            return Ok(None);
        }
        let at = self.start + i * PAIR;
        if &raw[at..at + 32] != key {
            return Ok(None);
        }
        Ok(Some((i, self.pair(raw, i)?)))
    }
    fn lower_expiry(&self, raw: &[u8], key: &[u8; EXPIRY]) -> usize {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.expiry + mid * EXPIRY;
            if &raw[at..at + EXPIRY] < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
    fn expiry_row(&self, raw: &[u8], i: usize) -> Result<[u8; EXPIRY]> {
        let at = self.expiry + i * EXPIRY;
        raw.get(at..at + EXPIRY)
            .ok_or(status::MALFORMED)?
            .try_into()
            .map_err(|_| status::MALFORMED)
    }
    fn expiry_index(&self, raw: &[u8], p: &ReferralPair) -> Result<usize> {
        let row = p.expiry();
        let i = self.lower_expiry(raw, &row);
        if i == self.count || self.expiry_row(raw, i)? != row {
            return Err(status::MALFORMED);
        }
        Ok(i)
    }
    fn replace_sorted(
        edits: &mut Vec<(usize, usize, Vec<u8>)>,
        start: usize,
        len: usize,
        remove: Option<usize>,
        insert: usize,
        bytes: Vec<u8>,
    ) {
        if let Some(old) = remove {
            if insert == old || insert == old + 1 {
                edits.push((start + old * len, len, bytes));
                return;
            }
            if insert < old {
                edits.push((start + insert * len, 0, bytes));
                edits.push((start + old * len, len, Vec::new()));
            } else {
                edits.push((start + old * len, len, Vec::new()));
                edits.push((start + insert * len, 0, bytes));
            }
        } else {
            edits.push((start + insert * len, 0, bytes));
        }
    }
    pub fn install(&mut self, raw: &[u8], pair: ReferralPair, now: u64) -> Result<()> {
        if pair.ends_at <= now {
            return Err(status::CLOSED);
        }
        let old = self.find(raw, &pair.key)?;
        if old.as_ref().is_some_and(|(_, p)| p.ends_at > now) {
            return Err(status::CLOSED);
        }
        let remove = if old.is_some() {
            old
        } else if self.count != 0 {
            let first = self.expiry_row(raw, 0)?;
            let end = u64::from_be_bytes(first[..8].try_into().unwrap());
            if end <= now {
                let key = first[8..].try_into().unwrap();
                let (i, p) = self.find(raw, &key)?.ok_or(status::MALFORMED)?;
                if p.expiry() != first {
                    return Err(status::MALFORMED);
                }
                Some((i, p))
            } else {
                None
            }
        } else {
            None
        };
        let count = self.count + 1 - usize::from(remove.is_some());
        let count = u32::try_from(count).map_err(|_| status::FULL)?;
        let mut bytes = Vec::with_capacity(PAIR);
        pair.write(&mut bytes);
        let expiry = pair.expiry();
        self.edits.clear();
        if !self.footer {
            bytes.extend_from_slice(&expiry);
            bytes.extend_from_slice(&count.to_le_bytes());
            self.edits.push((self.start, 0, bytes));
            return Ok(());
        }
        let remove_pair = remove.map(|(i, _)| i);
        let remove_expiry = remove
            .map(|(_, p)| self.expiry_index(raw, &p))
            .transpose()?;
        let insert_pair = self.lower_key(raw, &pair.key);
        let insert_expiry = self.lower_expiry(raw, &expiry);
        Self::replace_sorted(
            &mut self.edits,
            self.start,
            PAIR,
            remove_pair,
            insert_pair,
            bytes,
        );
        Self::replace_sorted(
            &mut self.edits,
            self.expiry,
            EXPIRY,
            remove_expiry,
            insert_expiry,
            expiry.to_vec(),
        );
        if count as usize != self.count {
            self.edits
                .push((raw.len() - 4, 4, count.to_le_bytes().to_vec()));
        }
        Ok(())
    }
    pub fn consume(&mut self, raw: &[u8], i: usize, pair: &ReferralPair) -> Result<()> {
        if pair.consumed {
            return Err(status::CLOSED);
        }
        self.expiry_index(raw, pair)?;
        self.edits
            .push((self.start + i * PAIR + 136, 1, alloc::vec![1]));
        Ok(())
    }
    pub fn append(&self, raw: &[u8], out: &mut Vec<u8>) {
        let mut at = self.start;
        for (offset, old, new) in &self.edits {
            out.extend_from_slice(&raw[at..*offset]);
            out.extend_from_slice(new);
            at = *offset + *old;
        }
        out.extend_from_slice(&raw[at..]);
    }
}

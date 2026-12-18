//! Patch lists for large states whose records are inserted, removed or
//! changed in place. A state above the full-replace cap answers with a
//! `DataPatchList`, which the runtime bounds by `MAX_PATCH_BYTES` new bytes in
//! at most `MAX_PATCH_RANGES` ranges. Removing one record from the middle of a
//! list shifts everything after it, so a plain byte diff would rewrite the rest
//! of the state; these helpers describe the edit by the records instead.

use alloc::vec::Vec;
use avm_contract_sdk::StatePatch;

use crate::{MAX_PATCH_BYTES, MAX_PATCH_RANGES};

/// Collects ranges of the old state in ascending order. Touching ranges are
/// joined, so the result is canonical: sorted and separated.
#[derive(Default)]
pub struct Builder {
    list: Vec<(usize, usize, Vec<u8>)>,
}

impl Builder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace `old_len` bytes at `offset` of the old state by `bytes`.
    /// Offsets must not decrease between calls.
    pub fn replace(&mut self, offset: usize, old_len: usize, bytes: &[u8]) {
        if old_len == 0 && bytes.is_empty() {
            return;
        }
        if let Some(last) = self.list.last_mut() {
            if last.0 + last.1 == offset {
                last.1 += old_len;
                last.2.extend_from_slice(bytes);
                return;
            }
        }
        self.list.push((offset, old_len, bytes.to_vec()));
    }

    /// The changes that turn `old`, found at `offset`, into `new`: the
    /// differing runs when both have one length, else one trimmed range.
    pub fn region(&mut self, offset: usize, old: &[u8], new: &[u8]) {
        if old == new {
            return;
        }
        if old.len() == new.len() {
            let mut i = 0;
            while i < old.len() {
                if old[i] == new[i] {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < old.len() && old[i..old.len().min(i + 8)] != new[i..old.len().min(i + 8)]
                {
                    i += 1;
                }
                self.replace(offset + start, i - start, &new[start..i]);
            }
            return;
        }
        let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        let room = old.len().min(new.len()) - prefix;
        let suffix = old
            .iter()
            .rev()
            .zip(new.iter().rev())
            .take(room)
            .take_while(|(a, b)| a == b)
            .count();
        self.replace(
            offset + prefix,
            old.len() - prefix - suffix,
            &new[prefix..new.len() - suffix],
        );
    }

    /// The canonical patch list over `old`, joining the closest ranges while
    /// there are more than the runtime accepts; `None` when its new bytes
    /// exceed the runtime's patch limit.
    pub fn finish(self, old: &[u8]) -> Option<Vec<StatePatch>> {
        let mut list = self.list;
        if list.len() > MAX_PATCH_RANGES {
            let mut gaps: Vec<usize> = list.windows(2).map(|w| w[1].0 - w[0].0 - w[0].1).collect();
            gaps.sort_unstable();
            let limit = gaps[list.len() - MAX_PATCH_RANGES - 1];
            let mut joined: Vec<(usize, usize, Vec<u8>)> = Vec::with_capacity(MAX_PATCH_RANGES);
            let mut extra = list.len() - MAX_PATCH_RANGES;
            for r in list {
                match joined.last_mut() {
                    Some(last) if extra > 0 && r.0 - last.0 - last.1 <= limit => {
                        let end = last.0 + last.1;
                        last.2.extend_from_slice(&old[end..r.0]);
                        last.2.extend_from_slice(&r.2);
                        last.1 = r.0 + r.1 - last.0;
                        extra -= 1;
                    }
                    _ => joined.push(r),
                }
            }
            list = joined;
        }
        if list.iter().map(|r| r.2.len()).sum::<usize>() > MAX_PATCH_BYTES {
            return None;
        }
        list.into_iter()
            .map(|(offset, old_len, new_bytes)| {
                Some(StatePatch {
                    offset: u32::try_from(offset).ok()?,
                    old_len: u32::try_from(old_len).ok()?,
                    new_bytes,
                })
            })
            .collect()
    }
}

/// Where the records of one list lie in an encoded state: the list's byte
/// range and the key and start of each record, in ascending key order.
pub struct Records<K> {
    pub start: usize,
    pub end: usize,
    pub at: Vec<(K, usize)>,
}

impl<K: Ord> Records<K> {
    fn span(&self, i: usize) -> (usize, usize) {
        let end = self.at.get(i + 1).map_or(self.end, |r| r.1);
        (self.at[i].1, end)
    }

    pub fn ascending(&self) -> bool {
        self.at.windows(2).all(|w| w[0].0 < w[1].0)
    }
}

/// Patches from `old` to `new`, two encodings of `head | records | tail`
/// whose records are strictly ascending by key: a record whose key is in
/// both is diffed in place, others are removed or inserted whole. The work
/// and the patch grow with the changed records, not with the whole list.
pub fn records<K: Ord>(
    old: &[u8],
    old_at: &Records<K>,
    new: &[u8],
    new_at: &Records<K>,
) -> Option<Vec<StatePatch>> {
    let mut b = Builder::new();
    b.region(0, &old[..old_at.start], &new[..new_at.start]);
    let (mut i, mut j) = (0, 0);
    while i < old_at.at.len() || j < new_at.at.len() {
        let order = match (old_at.at.get(i), new_at.at.get(j)) {
            (Some(o), Some(n)) => o.0.cmp(&n.0),
            (Some(_), None) => core::cmp::Ordering::Less,
            _ => core::cmp::Ordering::Greater,
        };
        match order {
            core::cmp::Ordering::Less => {
                let (s, e) = old_at.span(i);
                b.replace(s, e - s, &[]);
                i += 1;
            }
            core::cmp::Ordering::Greater => {
                let at = old_at.at.get(i).map_or(old_at.end, |r| r.1);
                let (s, e) = new_at.span(j);
                b.replace(at, 0, &new[s..e]);
                j += 1;
            }
            core::cmp::Ordering::Equal => {
                let (os, oe) = old_at.span(i);
                let (ns, ne) = new_at.span(j);
                b.region(os, &old[os..oe], &new[ns..ne]);
                i += 1;
                j += 1;
            }
        }
    }
    b.region(old_at.end, &old[old_at.end..], &new[new_at.end..]);
    b.finish(old)
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::testing::apply;
    use alloc::vec;

    fn encode(items: &[(u32, Vec<u8>)], tail: &[u8]) -> (Vec<u8>, Records<u32>) {
        let mut s = vec![9; 5];
        s.extend_from_slice(&(items.len() as u32).to_le_bytes());
        let start = s.len();
        let mut at = Vec::new();
        for (k, v) in items {
            at.push((*k, s.len()));
            s.extend_from_slice(v);
        }
        let end = s.len();
        s.extend_from_slice(tail);
        (s, Records { start, end, at })
    }

    fn check(old: &(Vec<u8>, Records<u32>), new: &(Vec<u8>, Records<u32>)) -> Vec<StatePatch> {
        let p = records(&old.0, &old.1, &new.0, &new.1).unwrap();
        assert_eq!(apply(&old.0, &p), new.0);
        assert!(p
            .windows(2)
            .all(|w| w[0].offset + w[0].old_len < w[1].offset));
        assert!(p.len() <= MAX_PATCH_RANGES);
        p
    }

    fn item(k: u32, len: usize) -> (u32, Vec<u8>) {
        (k, vec![k as u8; len])
    }

    #[test]
    fn removing_inserting_and_changing_records_patch_only_them() {
        let items: Vec<_> = (0..2_000)
            .map(|k| item(k * 2, 300 + (k as usize % 7)))
            .collect();
        let old = encode(&items, b"tail");
        let mut next = items.clone();
        next.retain(|(k, _)| k % 10 != 0);
        next.insert(5, item(11, 64));
        next[100].1[3] ^= 1;
        next.push(item(9_999, 40));
        let new = encode(&next, b"tail2");
        let p = check(&old, &new);
        let bytes: usize = p.iter().map(|x| x.new_bytes.len()).sum();
        assert!(bytes < 200, "{bytes}");
        check(&new, &old);
        check(&old, &encode(&[], b""));
        check(&encode(&items[..1_500], b"tail"), &old);
        assert!(records(&encode(&[], b"").0, &encode(&[], b"").1, &old.0, &old.1).is_none());
    }

    #[test]
    fn more_ranges_than_the_runtime_takes_are_joined() {
        let items: Vec<_> = (0..2_000).map(|k| item(k, 40)).collect();
        let old = encode(&items, b"");
        let mut next = items.clone();
        for (k, v) in next.iter_mut() {
            v[0] = *k as u8 ^ 0xff;
        }
        check(&old, &encode(&next, b""));
    }
}

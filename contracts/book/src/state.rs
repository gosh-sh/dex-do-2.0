//! Lazy fixed-record state with intrusive AVL indexes. Only records reached by
//! seller/expiry lookup or changed by the call are materialized and patched.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::{Deref, DerefMut};

use avm_contract_sdk::{MessageInput, MessageOutput, StateOutputMode, StateUpdate};
use common::{Out, Result};
use tee_market_api::book::{
    self, DeployGroup, Header, Links, RetainedBookRecord, EXPIRY_INDEX, NONE, OFFER_DATA,
    OFFER_LEN, SELLER_INDEX,
};
use tee_market_api::codec::Fixed;
use tee_market_api::{status, Address, Decode, Encode, FailedDeploy, StoredOffer, ROLE_BOOK};

use crate::{
    history::{Edit as HistoryEdit, History},
    MAX_OFFERS, MAX_STATE,
};

/// Fixed-width little-endian words avoid a generic per-byte slice comparison
/// on every unrelated retained record in the native paid-report path.
fn key_words(key: [u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes(key[0..8].try_into().unwrap()),
        u64::from_le_bytes(key[8..16].try_into().unwrap()),
        u64::from_le_bytes(key[16..24].try_into().unwrap()),
        u64::from_le_bytes(key[24..32].try_into().unwrap()),
    ]
}
#[inline]
fn raw_key_matches(raw: &[u8; RetainedBookRecord::LEN], words: &[u64; 4]) -> bool {
    u64::from_le_bytes(raw[1..9].try_into().unwrap()) == words[0]
        && u64::from_le_bytes(raw[9..17].try_into().unwrap()) == words[1]
        && u64::from_le_bytes(raw[17..25].try_into().unwrap()) == words[2]
        && u64::from_le_bytes(raw[25..33].try_into().unwrap()) == words[3]
}

/// An AVL tree of at most 2,000 nodes has fewer than 16 levels. The guard
/// rejects malformed links without allowing a stored cycle to consume a call.
const PATH_LIMIT: usize = 32;
// Callbacks rewrite the fixed header from the deployment count onwards.
const CALLBACK_CONTROL: usize = book::DEPLOYING;
/// Reserve virtual space for any future legal sparse benchmark, while the
/// native account stores and pays rent for only its actual bytes. Without
/// this admission reservation a sell/order could fill the state and a later
/// paid report would fail just because its historical keys grow.
pub(super) const MAX_BENCHMARK_HEADER: usize = book::HEADER_LEN
    + book::BOOSTS_CAPACITY
        .saturating_sub(book::HEADER_LEN - book::BOOSTS)
        .div_ceil(RetainedBookRecord::LEN)
        * RetainedBookRecord::LEN;

/// The fields needed by B3 and replacement checks. Reading them does not
/// decode an expired offer's registration or signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferSummary {
    pub seller_wallet: Address,
    pub provider: Vec<u8>,
    pub signed_at: u64,
    pub replay_horizon: u64,
    pub funds: u128,
    pub eligible: bool,
}

#[derive(Clone)]
struct GroupEdit {
    directory_at: usize,
    directory_old: usize,
    directory: Vec<u8>,
    body_at: usize,
    body_old: usize,
    body: Vec<u8>,
}

#[derive(Clone)]
pub struct State<'a> {
    raw: &'a [u8],
    pub head: Header,
    old_header_len: usize,
    old_offers: u32,
    old_failed: u32,
    records: BTreeMap<u32, Vec<u8>>,
    failures: BTreeMap<u32, FailedDeploy>,
    retained_at: usize,
    old_retained: usize,
    group_at: usize,
    group_body_at: usize,
    old_groups: usize,
    group_edit: Option<GroupEdit>,
    retained_count: usize,
    retained: BTreeMap<usize, RetainedBookRecord>,
    preserve_boosts: bool,
    indexed: bool,
    referrals: Option<crate::referrals::Referrals>,
    history: Option<History<'a>>,
    history_edit: Option<HistoryEdit>,
    /// FullReplace already requires an owned copy. Edit its offer block in
    /// place so index operations need neither an overlay lookup nor a clone.
    working: Option<Vec<u8>>,
    /// B10: this execution's own payouts so far, each its business amount plus
    /// its approved fixed outgoing funding (G6), counted once. Not stored.
    pub paid_out: u128,
    #[cfg(test)]
    pub reads: core::cell::Cell<usize>,
}

impl Deref for State<'_> {
    type Target = Header;
    fn deref(&self) -> &Header {
        &self.head
    }
}

impl DerefMut for State<'_> {
    fn deref_mut(&mut self) -> &mut Header {
        &mut self.head
    }
}

impl<'a> State<'a> {
    #[cfg(test)]
    pub fn open(raw: &'a [u8]) -> Result<Self> {
        Self::open_with(raw, false)
    }

    pub fn open_callback(raw: &'a [u8]) -> Result<Self> {
        Self::open_with(raw, true)
    }

    /// The caller proved this method does not read or write hourly totals.
    /// Keep their existing encoded region only while close_hours would be a
    /// no-op. On an hour change, use the same materialized history as before.
    #[cfg(test)]
    pub fn open_history_independent(raw: &'a [u8], hour: u64) -> Result<Self> {
        if raw.first() != Some(&ROLE_BOOK) {
            return Err(status::MALFORMED);
        }
        let bytes = &raw[1..];
        book::header_len(bytes).map_err(|_| status::MALFORMED)?;
        let len = u32::read(&bytes[book::BOOSTS_LEN..book::BOOSTS]) as usize;
        let mut r = tee_market_api::Reader::new(&bytes[book::BOOSTS..book::BOOSTS + len]);
        let _: Option<u64> = r.get().map_err(|_| status::MALFORMED)?;
        let stored_hour: u64 = r.get().map_err(|_| status::MALFORMED)?;
        if hour > stored_hour {
            return Self::open(raw);
        }
        // Persisted history was produced by the full checked decoder and
        // writers. Check the complete variable region's layout/bounds, but
        // do not allocate or rewrite its immutable price records.
        book::boosts_layout(bytes).map_err(|_| status::MALFORMED)?;
        Self::open_callback(raw)
    }

    pub fn open_lazy(raw: &'a [u8], hour: u64) -> Result<Self> {
        let mut state = Self::open_callback(raw)?;
        let history = History::open(&raw[1..], hour)?;
        state.head.boosts = history.delta();
        state.history = Some(history);
        Ok(state)
    }

    pub fn history_eligible(&self, rates: &tee_market_api::Rates) -> bool {
        self.history.as_ref().map_or_else(
            || crate::eligible(&self.head.boosts, rates),
            |h| h.eligible(rates),
        )
    }

    pub fn history_class(&self) -> tee_market_api::SellerClass {
        self.history
            .as_ref()
            .map_or(self.head.boosts.snapshot.class, History::class)
    }

    #[cfg(test)]
    pub fn preserves_history(&self) -> bool {
        self.preserve_boosts
    }

    fn open_with(raw: &'a [u8], preserve_boosts: bool) -> Result<Self> {
        if raw.first() != Some(&ROLE_BOOK) {
            return Err(status::MALFORMED);
        }
        let head = if preserve_boosts {
            Header::decode_control(&raw[1..])
        } else {
            Header::decode(&raw[1..])
        }
        .map_err(|_| status::MALFORMED)?;
        if head.offers as usize > MAX_OFFERS {
            return Err(status::MALFORMED);
        }
        let old_header_len = book::header_len(&raw[1..]).map_err(|_| status::MALFORMED)?;
        let retained_at = 1 + head
            .state_len_at(old_header_len)
            .map_err(|_| status::MALFORMED)?;
        let old_retained = head.retained_count as usize;
        let old_groups = head.group_count as usize;
        let group_at = old_retained
            .checked_mul(RetainedBookRecord::LEN)
            .and_then(|n| retained_at.checked_add(n))
            .ok_or(status::MALFORMED)?;
        let group_body_at = old_groups
            .checked_mul(DeployGroup::LEN)
            .and_then(|n| group_at.checked_add(n))
            .ok_or(status::MALFORMED)?;
        let referrals = if raw[1..5] == book::INDEXED_MAGIC {
            Some(crate::referrals::Referrals::open(raw)?)
        } else {
            None
        };
        if group_body_at > referrals.as_ref().map_or(raw.len(), |r| r.start) {
            return Err(status::MALFORMED);
        }
        Ok(Self {
            raw,
            old_header_len,
            old_offers: head.offers,
            old_failed: head.failed,
            head,
            records: BTreeMap::new(),
            failures: BTreeMap::new(),
            retained_at,
            old_retained,
            group_at,
            group_body_at,
            old_groups,
            group_edit: None,
            retained_count: old_retained,
            retained: BTreeMap::new(),
            preserve_boosts,
            indexed: book::indexed_magic(&raw[1..5]),
            referrals,
            history: None,
            history_edit: None,
            working: None,
            paid_out: 0,
            #[cfg(test)]
            reads: core::cell::Cell::new(0),
        })
    }

    pub fn enable_full_replace(&mut self) {
        let end = 1 + self.old_header_len + self.old_offers as usize * OFFER_LEN;
        let mut working = Vec::with_capacity(self.raw.len() + OFFER_LEN + FailedDeploy::LEN);
        working.extend_from_slice(&self.raw[..end]);
        self.working = Some(working);
    }

    fn record(&self, n: u32) -> Result<&[u8]> {
        #[cfg(test)]
        self.reads.set(self.reads.get() + 1);
        if n >= self.head.offers {
            return Err(status::MALFORMED);
        }
        let at = 1 + self.old_header_len + n as usize * OFFER_LEN;
        if let Some(working) = &self.working {
            return working.get(at..at + OFFER_LEN).ok_or(status::MALFORMED);
        }
        if let Some(record) = self.records.get(&n) {
            return Ok(record);
        }
        if n >= self.old_offers {
            return Err(status::MALFORMED);
        }
        self.raw.get(at..at + OFFER_LEN).ok_or(status::MALFORMED)
    }

    fn record_mut(&mut self, n: u32) -> Result<&mut [u8]> {
        use alloc::collections::btree_map::Entry;
        if n >= self.head.offers {
            return Err(status::MALFORMED);
        }
        let at = 1 + self.old_header_len + n as usize * OFFER_LEN;
        if let Some(working) = &mut self.working {
            return working.get_mut(at..at + OFFER_LEN).ok_or(status::MALFORMED);
        }
        match self.records.entry(n) {
            Entry::Occupied(entry) => Ok(entry.into_mut().as_mut_slice()),
            Entry::Vacant(entry) => {
                if n >= self.old_offers {
                    return Err(status::MALFORMED);
                }
                Ok(entry
                    .insert(self.raw[at..at + OFFER_LEN].to_vec())
                    .as_mut_slice())
            }
        }
    }

    fn write_record(&mut self, n: u32, record: Vec<u8>) {
        if let Some(working) = &mut self.working {
            let at = 1 + self.old_header_len + n as usize * OFFER_LEN;
            if at == working.len() {
                working.extend_from_slice(&record);
            } else {
                working[at..at + OFFER_LEN].copy_from_slice(&record);
            }
        } else {
            self.records.insert(n, record);
        }
    }

    fn links(&self, n: u32, index: usize) -> Result<Links> {
        let links = Links::read(self.record(n)?, index);
        if links.height == 0
            || links.height as usize > PATH_LIMIT
            || [links.left, links.right, links.parent]
                .into_iter()
                .any(|p| p != NONE && (p >= self.head.offers || p == n))
        {
            return Err(status::MALFORMED);
        }
        Ok(links)
    }

    fn set_links(&mut self, n: u32, index: usize, links: Links) -> Result<()> {
        links.write(self.record_mut(n)?, index);
        Ok(())
    }

    fn root(&self, index: usize) -> u32 {
        if index == SELLER_INDEX {
            self.head.seller_root
        } else {
            self.head.expiry_root
        }
    }

    fn set_root(&mut self, index: usize, root: u32) {
        if index == SELLER_INDEX {
            self.head.seller_root = root;
        } else {
            self.head.expiry_root = root;
        }
    }

    fn seller(&self, n: u32) -> Result<Address> {
        Ok(Address(<[u8; 64]>::read(&self.record(n)?[OFFER_DATA..])))
    }

    fn seller_key(&self, n: u32) -> Result<(Address, &[u8])> {
        let raw = self.record(n)?;
        let provider = book::offer_provider(raw).map_err(|_| status::MALFORMED)?;
        Ok((Address(<[u8; 64]>::read(&raw[OFFER_DATA..])), provider))
    }

    fn expiry(&self, n: u32) -> Result<u64> {
        Ok(u64::read(&self.record(n)?[book::EXPIRES_AT..]))
    }

    fn compare(&self, a: u32, b: u32, index: usize) -> Result<Ordering> {
        if index == EXPIRY_INDEX {
            let expiry = self.expiry(a)?.cmp(&self.expiry(b)?);
            if expiry != Ordering::Equal {
                return Ok(expiry);
            }
        }
        Ok(self.seller_key(a)?.cmp(&self.seller_key(b)?))
    }

    pub fn find(&self, seller: Address, provider: &[u8]) -> Result<Option<u32>> {
        let mut n = self.head.seller_root;
        for _ in 0..PATH_LIMIT {
            if n == NONE {
                return Ok(None);
            }
            let order = (seller, provider).cmp(&self.seller_key(n)?);
            if order == Ordering::Equal {
                return Ok(Some(n));
            }
            let links = self.links(n, SELLER_INDEX)?;
            n = if order == Ordering::Less {
                links.left
            } else {
                links.right
            };
        }
        Err(status::MALFORMED)
    }

    pub fn offer(&self, n: u32) -> Result<StoredOffer> {
        book::read_offer(self.record(n)?).map_err(|_| status::MALFORMED)
    }

    pub fn summary(&self, n: u32) -> Result<OfferSummary> {
        let raw = self.record(n)?;
        let provider = book::offer_provider(raw).map_err(|_| status::MALFORMED)?;
        let eligible = match raw[book::STORED_AT - 1] {
            0 => false,
            1 => true,
            _ => return Err(status::MALFORMED),
        };
        Ok(OfferSummary {
            seller_wallet: Address(<[u8; 64]>::read(&raw[OFFER_DATA..])),
            provider: provider.to_vec(),
            signed_at: u64::read(&raw[book::SIGNED_AT..]),
            replay_horizon: u64::read(&raw[book::REPLAY_HORIZON..]),
            funds: u128::read(&raw[book::FUNDS..]),
            eligible,
        })
    }

    fn minimum(&self, mut n: u32, index: usize) -> Result<u32> {
        for _ in 0..PATH_LIMIT {
            if n == NONE {
                return Ok(NONE);
            }
            let links = self.links(n, index)?;
            if links.left == NONE {
                return Ok(n);
            }
            n = links.left;
        }
        Err(status::MALFORMED)
    }

    fn subtree_has_other_seller(&self, n: u32, seller: Address) -> Result<bool> {
        if n == NONE {
            return Ok(false);
        }
        let raw = self.record(n)?;
        Ok(!Links::read(raw, EXPIRY_INDEX).one_seller
            || raw[OFFER_DATA..OFFER_DATA + 64] != seller.0)
    }

    pub fn earliest_expired(&self, now: u64, sender: Option<Address>) -> Result<Option<u32>> {
        let n = match sender {
            Some(sender) => self.minimum_other_seller(sender)?,
            None => self.minimum(self.head.expiry_root, EXPIRY_INDEX)?,
        };
        Ok(if n != NONE && self.expiry(n)? <= now {
            Some(n)
        } else {
            None
        })
    }

    fn minimum_other_seller(&self, sender: Address) -> Result<u32> {
        let mut n = self.head.expiry_root;
        if !self.subtree_has_other_seller(n, sender)? {
            return Ok(NONE);
        }
        for _ in 0..PATH_LIMIT {
            let links = self.links(n, EXPIRY_INDEX)?;
            if self.subtree_has_other_seller(links.left, sender)? {
                n = links.left;
            } else if self.seller(n)? != sender {
                return Ok(n);
            } else {
                n = links.right;
            }
        }
        Err(status::MALFORMED)
    }

    fn height(&self, n: u32, index: usize) -> Result<u32> {
        if n == NONE {
            Ok(0)
        } else {
            Ok(self.links(n, index)?.height)
        }
    }

    fn update_metadata(&mut self, n: u32, index: usize) -> Result<Links> {
        let mut links = self.links(n, index)?;
        let old = links;
        links.height = 1 + self
            .height(links.left, index)?
            .max(self.height(links.right, index)?);
        if index == EXPIRY_INDEX {
            let seller = self.seller(n)?;
            links.one_seller = !self.subtree_has_other_seller(links.left, seller)?
                && !self.subtree_has_other_seller(links.right, seller)?;
        }
        if links != old {
            self.set_links(n, index, links)?;
        }
        Ok(links)
    }

    fn set_parent(&mut self, n: u32, index: usize, parent: u32) -> Result<()> {
        if n != NONE {
            let mut links = self.links(n, index)?;
            if links.parent == parent {
                return Ok(());
            }
            links.parent = parent;
            self.set_links(n, index, links)?;
        }
        Ok(())
    }

    fn replace_child(&mut self, parent: u32, index: usize, old: u32, new: u32) -> Result<()> {
        self.replace_link(parent, index, old, new)?;
        self.set_parent(new, index, parent)
    }

    fn replace_link(&mut self, parent: u32, index: usize, old: u32, new: u32) -> Result<()> {
        if parent == NONE {
            if self.root(index) != old {
                return Err(status::MALFORMED);
            }
            self.set_root(index, new);
        } else {
            let mut links = self.links(parent, index)?;
            if links.left == old {
                links.left = new;
            } else if links.right == old {
                links.right = new;
            } else {
                return Err(status::MALFORMED);
            }
            self.set_links(parent, index, links)?;
        }
        Ok(())
    }

    fn rotate(&mut self, n: u32, index: usize, left: bool) -> Result<u32> {
        let mut a = self.links(n, index)?;
        let child = if left { a.right } else { a.left };
        if child == NONE {
            return Err(status::MALFORMED);
        }
        let mut b = self.links(child, index)?;
        let middle = if left { b.left } else { b.right };
        self.replace_child(a.parent, index, n, child)?;
        self.set_parent(middle, index, n)?;
        a.parent = child;
        if left {
            a.right = middle;
            b.left = n;
        } else {
            a.left = middle;
            b.right = n;
        }
        b.parent = self.links(child, index)?.parent;
        self.set_links(n, index, a)?;
        self.set_links(child, index, b)?;
        self.update_metadata(n, index)?;
        self.update_metadata(child, index)?;
        Ok(child)
    }

    fn rebalance(&mut self, mut n: u32, index: usize) -> Result<()> {
        for _ in 0..PATH_LIMIT {
            if n == NONE {
                return Ok(());
            }
            let links = self.links(n, index)?;
            let old_height = links.height;
            let left = self.height(links.left, index)?;
            let right = self.height(links.right, index)?;
            self.update_metadata(n, index)?;
            let root = if left > right + 1 {
                let l = self.links(links.left, index)?;
                if self.height(l.left, index)? < self.height(l.right, index)? {
                    self.rotate(links.left, index, true)?;
                }
                self.rotate(n, index, false)?
            } else if right > left + 1 {
                let r = self.links(links.right, index)?;
                if self.height(r.right, index)? < self.height(r.left, index)? {
                    self.rotate(links.right, index, false)?;
                }
                self.rotate(n, index, true)?
            } else {
                n
            };
            let balanced = self.links(root, index)?;
            // An expiry subtree can gain or lose an owner without changing height.
            if index == SELLER_INDEX && balanced.height == old_height {
                return Ok(());
            }
            n = balanced.parent;
        }
        Err(status::MALFORMED)
    }

    fn insert_index(&mut self, n: u32, index: usize) -> Result<()> {
        self.set_links(
            n,
            index,
            Links {
                one_seller: index == EXPIRY_INDEX,
                ..Links::default()
            },
        )?;
        let mut parent = self.root(index);
        if parent == NONE {
            self.set_root(index, n);
            return Ok(());
        }
        for _ in 0..PATH_LIMIT {
            let order = self.compare(n, parent, index)?;
            if order == Ordering::Equal {
                return Err(status::MALFORMED);
            }
            let mut links = self.links(parent, index)?;
            let child = if order == Ordering::Less {
                &mut links.left
            } else {
                &mut links.right
            };
            if *child == NONE {
                *child = n;
                self.set_links(parent, index, links)?;
                self.set_parent(n, index, parent)?;
                return self.rebalance(parent, index);
            }
            parent = *child;
        }
        Err(status::MALFORMED)
    }

    fn remove_index(&mut self, n: u32, index: usize) -> Result<()> {
        let links = self.links(n, index)?;
        let start;
        if links.left == NONE || links.right == NONE {
            let child = if links.left == NONE {
                links.right
            } else {
                links.left
            };
            self.replace_child(links.parent, index, n, child)?;
            start = links.parent;
        } else {
            let next = self.minimum(links.right, index)?;
            let mut successor = self.links(next, index)?;
            if successor.parent == n {
                start = next;
            } else {
                start = successor.parent;
                self.replace_child(successor.parent, index, next, successor.right)?;
                successor.right = links.right;
                self.set_parent(links.right, index, next)?;
            }
            self.replace_child(links.parent, index, n, next)?;
            successor.parent = links.parent;
            successor.left = links.left;
            successor.height = links.height;
            self.set_parent(links.left, index, next)?;
            self.set_links(next, index, successor)?;
        }
        self.rebalance(start, index)
    }

    pub fn insert(&mut self, offer: StoredOffer) -> Result<u32> {
        if self.head.offers as usize >= MAX_OFFERS {
            return Err(status::FULL);
        }
        let n = self.head.offers;
        self.head.offers += 1;
        self.head.liabilities = self
            .head
            .liabilities
            .checked_add(offer.funds)
            .ok_or(status::MALFORMED)?;
        self.write_record(n, book::offer_record(&offer));
        self.insert_index(n, SELLER_INDEX)?;
        self.insert_index(n, EXPIRY_INDEX)?;
        Ok(n)
    }

    pub fn replace(&mut self, n: u32, offer: StoredOffer) -> Result<()> {
        if self.seller_key(n)? != (offer.seller_wallet, offer.provider_id.as_slice()) {
            return Err(status::MALFORMED);
        }
        let old_funds = u128::read(&self.record(n)?[book::FUNDS..]);
        self.remove_index(n, EXPIRY_INDEX)?;
        let seller_links = self.links(n, SELLER_INDEX)?;
        let mut record = book::offer_record(&offer);
        seller_links.write(&mut record, SELLER_INDEX);
        self.write_record(n, record);
        self.head.liabilities = self
            .head
            .liabilities
            .checked_sub(old_funds)
            .and_then(|n| n.checked_add(offer.funds))
            .ok_or(status::MALFORMED)?;
        self.insert_index(n, EXPIRY_INDEX)
    }

    pub fn set_funds(&mut self, n: u32, funds: u128) -> Result<()> {
        let old = u128::read(&self.record(n)?[book::FUNDS..]);
        self.head.liabilities = self
            .head
            .liabilities
            .checked_sub(old)
            .and_then(|n| n.checked_add(funds))
            .ok_or(status::MALFORMED)?;
        self.record_mut(n)?[book::FUNDS..book::FUNDS + 16].copy_from_slice(&funds.to_le_bytes());
        Ok(())
    }

    pub fn set_slots(&mut self, n: u32, remaining: u32) -> Result<()> {
        self.record_mut(n)?[book::REMAINING_SLOTS..book::REMAINING_SLOTS + 4]
            .copy_from_slice(&remaining.to_le_bytes());
        Ok(())
    }

    pub fn remove(&mut self, n: u32) -> Result<OfferSummary> {
        let offer = self.summary(n)?;
        self.remove_index(n, SELLER_INDEX)?;
        self.remove_index(n, EXPIRY_INDEX)?;
        let last = self.head.offers - 1;
        if n != last {
            let moved = self.record(last)?.to_vec();
            for index in [SELLER_INDEX, EXPIRY_INDEX] {
                let links = Links::read(&moved, index);
                // The moved record already contains its correct parent.
                // Updating the discarded record here would be wasted work.
                self.replace_link(links.parent, index, last, n)?;
                self.set_parent(links.left, index, n)?;
                self.set_parent(links.right, index, n)?;
            }
            self.write_record(n, moved);
        }
        if let Some(working) = &mut self.working {
            working.truncate(1 + self.old_header_len + last as usize * OFFER_LEN);
        } else {
            self.records.remove(&last);
        }
        self.head.offers -= 1;
        self.head.liabilities = self
            .head
            .liabilities
            .checked_sub(offer.funds)
            .ok_or(status::MALFORMED)?;
        Ok(offer)
    }

    pub fn failed_at(&self, n: u32) -> Result<FailedDeploy> {
        if n >= self.head.failed {
            return Err(status::MALFORMED);
        }
        if let Some(f) = self.failures.get(&n) {
            return Ok(*f);
        }
        let at = 1
            + self.old_header_len
            + self.old_offers as usize * OFFER_LEN
            + n as usize * FailedDeploy::LEN;
        FailedDeploy::from_bytes(&self.raw[at..at + FailedDeploy::LEN])
            .map_err(|_| status::MALFORMED)
    }

    pub fn reclaim(&mut self, stream: Address) -> Result<FailedDeploy> {
        let mut found = None;
        for n in 0..self.head.failed {
            if self.failed_at(n)?.stream == stream {
                found = Some(n);
                break;
            }
        }
        let n = found.ok_or(status::CLOSED)?;
        let failed = self.failed_at(n)?;
        let last = self.head.failed - 1;
        if n != last {
            self.failures.insert(n, self.failed_at(last)?);
        }
        self.failures.remove(&last);
        self.head.failed -= 1;
        self.head.liabilities = self
            .head
            .liabilities
            .checked_sub(failed.amount)
            .ok_or(status::MALFORMED)?;
        Ok(failed)
    }

    pub fn keep_failure(&mut self, failed: FailedDeploy) -> Result<()> {
        let n = self.head.failed;
        self.head.failed = n.checked_add(1).ok_or(status::FULL)?;
        self.head.liabilities = self
            .head
            .liabilities
            .checked_add(failed.amount)
            .ok_or(status::MALFORMED)?;
        self.failures.insert(n, failed);
        Ok(())
    }

    fn retained_record_raw(&self, n: usize) -> Result<&[u8]> {
        let start = self.retained_at + n * RetainedBookRecord::LEN;
        self.raw
            .get(start..start + RetainedBookRecord::LEN)
            .ok_or(status::MALFORMED)
    }

    fn retained_record(&self, n: usize) -> Result<RetainedBookRecord> {
        if let Some(record) = self.retained.get(&n) {
            return Ok(*record);
        }
        RetainedBookRecord::read(self.retained_record_raw(n)?).map_err(|_| status::MALFORMED)
    }

    /// One group lookup per business call. Directory entries sorted by
    /// account allow direct binary search; offset is a sum of compact
    /// lengths, never a scan/copy of S1 payload or ordinary metadata.
    fn group_index(&self, account: [u8; 32]) -> Result<(usize, Option<&[u8]>)> {
        if self.group_edit.is_some() {
            return Err(status::MALFORMED);
        }
        let mut lo = 0;
        let mut hi = self.old_groups;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.group_at + mid * DeployGroup::LEN;
            match self.raw[at + 1..at + 33].cmp(&account) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Ok((mid, Some(&self.raw[at..at + DeployGroup::LEN]))),
            }
        }
        Ok((lo, None))
    }

    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn group_body(&self, index: usize) -> Result<usize> {
        let start = self.group_at;
        let end = start + index * DeployGroup::LEN;
        let mut records = 0usize;
        for entry in self.raw[start..end].chunks_exact(DeployGroup::LEN) {
            if self.indexed && entry[0] == 16 {
                continue;
            }
            if entry[59] > 1 {
                return Err(status::MALFORMED);
            }
            records = records
                .checked_add(usize::from(u16::read(&entry[57..59])) + usize::from(entry[59]))
                .ok_or(status::MALFORMED)?;
        }
        let at = records
            .checked_mul(DeployGroup::LEN)
            .and_then(|n| self.group_body_at.checked_add(n))
            .ok_or(status::MALFORMED)?;
        if at > self.group_end() {
            return Err(status::MALFORMED);
        }
        Ok(at)
    }

    pub fn group(&self, account: [u8; 32]) -> Result<Option<(usize, DeployGroup)>> {
        let (i, g) = self.group_index(account)?;
        g.filter(|g| !(self.indexed && g[0] == 16))
            .map(|g| {
                DeployGroup::read(g)
                    .map(|g| (i, g))
                    .map_err(|_| status::MALFORMED)
            })
            .transpose()
    }

    fn coverage_at(&self, at: usize, g: DeployGroup) -> Result<Option<RetainedBookRecord>> {
        if !g.covered {
            return Ok(None);
        }
        let record = RetainedBookRecord::read(
            self.raw
                .get(at..at + RetainedBookRecord::LEN)
                .ok_or(status::MALFORMED)?,
        )
        .map_err(|_| status::MALFORMED)?;
        if !matches!(record,RetainedBookRecord::CoveredStream{account,..} if account==g.account) {
            return Err(status::MALFORMED);
        }
        Ok(Some(record))
    }

    pub fn group_coverage(&self, account: [u8; 32]) -> Result<Option<RetainedBookRecord>> {
        let (i, entry) = self.group_index(account)?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        if self.indexed && entry[0] == 16 {
            return RetainedBookRecord::read(entry)
                .map(Some)
                .map_err(|_| status::MALFORMED);
        }
        let g = DeployGroup::read(entry).map_err(|_| status::MALFORMED)?;
        if !g.covered {
            return Ok(None);
        }
        self.coverage_at(self.group_body(i)?, g)
    }

    pub fn indexed_coverage(&self) -> bool {
        self.indexed
    }

    /// New orders use the indexed coverage layout. An existing Book may
    /// drain old ordinary coverage at its original funding before promotion.
    pub fn ensure_indexed_for_order(&mut self) -> Result<()> {
        if self.indexed {
            return Ok(());
        }
        if self.raw[self.retained_at..self.group_at]
            .as_chunks::<{ RetainedBookRecord::LEN }>()
            .0
            .iter()
            .any(|entry| entry[0] == 16)
        {
            return Err(status::NOT_READY);
        }
        self.history
            .as_ref()
            .ok_or(status::MALFORMED)?
            .ensure_promotion()?;
        self.indexed = true;
        if !self.has_legacy_referrals() {
            self.referrals = Some(crate::referrals::Referrals::empty(self.raw.len()));
        }
        Ok(())
    }

    fn has_legacy_referrals(&self) -> bool {
        self.raw[self.retained_at..self.group_at]
            .as_chunks::<{ RetainedBookRecord::LEN }>()
            .0
            .iter()
            .any(|r| matches!(r[0], 6 | 7))
    }
    fn group_end(&self) -> usize {
        self.referrals.as_ref().map_or(self.raw.len(), |r| r.start)
    }
    fn indexed_magic(&self) -> [u8; 4] {
        if self.referrals.is_some() {
            book::INDEXED_MAGIC
        } else {
            book::COVERAGE_MAGIC
        }
    }
    pub fn install_referral(&mut self, pair: book::ReferralPair, now: u64) -> Result<()> {
        if self.referrals.is_none() {
            if self.has_legacy_referrals() {
                return Err(status::NOT_READY);
            }
            self.ensure_indexed_for_order()?;
            if self.referrals.is_none() {
                self.referrals = Some(crate::referrals::Referrals::empty(self.raw.len()));
            }
        }
        self.referrals
            .as_mut()
            .unwrap()
            .install(self.raw, pair, now)
    }
    pub fn indexed_referrals(&self) -> bool {
        self.referrals.is_some()
    }
    pub fn referral_pair(&self, key: &[u8; 32]) -> Result<Option<(usize, book::ReferralPair)>> {
        self.referrals
            .as_ref()
            .ok_or(status::MALFORMED)?
            .find(self.raw, key)
    }
    pub fn consume_referral_pair(&mut self, i: usize, pair: &book::ReferralPair) -> Result<()> {
        self.referrals
            .as_mut()
            .ok_or(status::MALFORMED)?
            .consume(self.raw, i, pair)
    }

    pub fn insert_group(
        &mut self,
        account: [u8; 32],
        counter: u64,
        backing: u128,
        init: &[u8],
        coverage: Option<RetainedBookRecord>,
    ) -> Result<()> {
        let (i, found) = self.group_index(account)?;
        if found.is_some() {
            return Err(status::MALFORMED);
        }
        let parts = book::stream_init_records(account, counter, init);
        let mut body = Vec::new();
        if let Some(record) = coverage {
            record.write(&mut body);
        }
        for &record in &parts {
            record.write(&mut body);
        }
        let mut directory = Vec::new();
        DeployGroup {
            account,
            counter,
            backing,
            parts: parts.len().try_into().map_err(|_| status::FULL)?,
            covered: coverage.is_some(),
            pending: true,
        }
        .write(&mut directory);
        self.group_edit = Some(GroupEdit {
            directory_at: self.group_at + i * DeployGroup::LEN,
            directory_old: 0,
            directory,
            body_at: self.group_body(i)?,
            body_old: 0,
            body,
        });
        self.head.group_count += 1;
        self.head.deploying += 1;
        Ok(())
    }

    /// The caller has already checked pending/failed status. On successful
    /// deployment only the covered attribution becomes an ordinary record.
    /// On failure the exact S1 is left intact and only its coverage removed.
    pub fn settle_group(
        &mut self,
        i: usize,
        mut g: DeployGroup,
        delete: bool,
        keep_coverage: bool,
    ) -> Result<()> {
        let at = self.group_body(i)?;
        let coverage = self.coverage_at(at, g)?;
        if at
            .checked_add(g.body_len())
            .is_none_or(|end| end > self.group_end())
        {
            return Err(status::MALFORMED);
        }
        let body_old = if delete {
            g.body_len()
        } else {
            usize::from(g.covered) * DeployGroup::LEN
        };
        let mut directory = Vec::new();
        if g.pending {
            self.head.deploying = self
                .head
                .deploying
                .checked_sub(1)
                .ok_or(status::MALFORMED)?;
        }
        let indexed_coverage = self.indexed && delete && keep_coverage && coverage.is_some();
        if indexed_coverage {
            coverage.unwrap().write(&mut directory);
        } else if delete {
            self.head.group_count -= 1;
        } else {
            g.pending = false;
            g.covered = false;
            g.write(&mut directory);
        }
        self.group_edit = Some(GroupEdit {
            directory_at: self.group_at + i * DeployGroup::LEN,
            directory_old: DeployGroup::LEN,
            directory,
            body_at: at,
            body_old,
            body: Vec::new(),
        });
        if keep_coverage && !indexed_coverage {
            if let Some(record) = coverage {
                self.append_retained(record)?;
            }
        }
        Ok(())
    }

    pub fn clear_group_coverage(&mut self, account: [u8; 32]) -> Result<()> {
        let (i, entry) = self.group_index(account)?;
        let Some(entry) = entry else {
            return Ok(());
        };
        if self.indexed && entry[0] == 16 {
            RetainedBookRecord::read(entry).map_err(|_| status::MALFORMED)?;
            self.group_edit = Some(GroupEdit {
                directory_at: self.group_at + i * DeployGroup::LEN,
                directory_old: DeployGroup::LEN,
                directory: Vec::new(),
                body_at: self.group_body_at,
                body_old: 0,
                body: Vec::new(),
            });
            self.head.group_count -= 1;
            return Ok(());
        }
        let mut g = DeployGroup::read(entry).map_err(|_| status::MALFORMED)?;
        if !g.covered {
            return Ok(());
        }
        let at = self.group_body(i)?;
        self.coverage_at(at, g)?;
        g.covered = false;
        let mut directory = Vec::new();
        g.write(&mut directory);
        self.group_edit = Some(GroupEdit {
            directory_at: self.group_at + i * DeployGroup::LEN,
            directory_old: DeployGroup::LEN,
            directory,
            body_at: at,
            body_old: DeployGroup::LEN,
            body: Vec::new(),
        });
        Ok(())
    }

    fn group_len(&self) -> usize {
        let raw_len = self.raw.len() - self.group_at;
        let len = self.group_edit.as_ref().map_or(raw_len, |e| {
            raw_len - e.directory_old - e.body_old + e.directory.len() + e.body.len()
        });
        len.checked_add_signed(self.referrals.as_ref().map_or(0, |r| r.delta()))
            .expect("bounded referral edits")
    }

    #[cfg(not(feature = "provider-eligibility-prototype"))]
    pub fn find_retained(
        &self,
        predicate: impl Fn(RetainedBookRecord) -> bool,
    ) -> Result<Option<(usize, RetainedBookRecord)>> {
        for n in 0..self.retained_count {
            let record = self.retained_record(n)?;
            if predicate(record) {
                return Ok(Some((n, record)));
            }
        }
        Ok(None)
    }

    /// Match only the fixed tag/key fields of records needed by the paid
    /// report, expiry and covered order hot paths. Decode the matching row
    /// only; an in-call overwrite still wins and preserves first-match order.
    fn find_retained_raw(
        &self,
        raw_matches: impl Fn(&[u8; RetainedBookRecord::LEN]) -> bool,
        matches: impl Fn(&RetainedBookRecord) -> bool,
    ) -> Result<Option<(usize, RetainedBookRecord)>> {
        let overlay = self
            .retained
            .range(..self.retained_count)
            .find(|(_, r)| matches(r))
            .map(|(&n, &r)| (n, r));
        let raw_count = self
            .old_retained
            .min(self.retained_count)
            .min(overlay.map_or(usize::MAX, |(n, _)| n));
        let raw = self
            .raw
            .get(self.retained_at..self.retained_at + raw_count * RetainedBookRecord::LEN)
            .ok_or(status::MALFORMED)?;
        for (n, r) in raw
            .as_chunks::<{ RetainedBookRecord::LEN }>()
            .0
            .iter()
            .enumerate()
        {
            if raw_matches(r) && !self.retained.contains_key(&n) {
                let record = RetainedBookRecord::read(r).map_err(|_| status::MALFORMED)?;
                if matches(&record) {
                    return Ok(Some((n, record)));
                }
            }
        }
        Ok(overlay)
    }
    pub fn find_covered_retained(
        &self,
        account: [u8; 32],
    ) -> Result<Option<(usize, RetainedBookRecord)>> {
        let words = key_words(account);
        self.find_retained_raw(
            |r| r[0] == 16 && raw_key_matches(r, &words),
            |r| matches!(r,RetainedBookRecord::CoveredStream{account:a,..} if *a==account),
        )
    }
    pub fn find_offer_replay(
        &self,
        key: Option<[u8; 32]>,
        now: u64,
    ) -> Result<Option<(usize, RetainedBookRecord)>> {
        let words = key.map(key_words);
        let same = |k: [u8; 32], end: u64| match key {
            Some(want) => k == want && end > now,
            None => end <= now,
        };
        self.find_retained_raw(|r|r[0]==1&&match &words {Some(want)=>raw_key_matches(r,want)&&u64::read(&r[41..])>now,None=>u64::read(&r[41..])<=now},|r|matches!(r,RetainedBookRecord::OfferReplay{key,expires_at,..} if same(*key,*expires_at)))
    }
    pub fn find_referral_authorization(
        &self,
        key: [u8; 32],
    ) -> Result<Option<(usize, RetainedBookRecord)>> {
        let words = key_words(key);
        self.find_retained_raw(
            |r| r[0] == 7 && raw_key_matches(r, &words),
            |r| matches!(r,RetainedBookRecord::ReferralAuthorization{key:k,..} if *k==key),
        )
    }
    pub fn find_referral_purchase(
        &self,
        binding: [u8; 32],
    ) -> Result<Option<(usize, RetainedBookRecord)>> {
        let words = key_words(binding);
        self.find_retained_raw(
            |r| r[0] == 6 && raw_key_matches(r, &words),
            |r| matches!(r,RetainedBookRecord::ReferralPurchase{binding:b,..} if *b==binding),
        )
    }

    pub fn append_retained(&mut self, record: RetainedBookRecord) -> Result<()> {
        self.retained.insert(self.retained_count, record);
        self.retained_count += 1;
        self.head.retained_count += 1;
        Ok(())
    }

    pub fn replace_retained(&mut self, n: usize, record: RetainedBookRecord) -> Result<()> {
        self.retained.insert(n, record);
        Ok(())
    }

    pub fn remove_retained(&mut self, n: usize) -> Result<()> {
        let last = self.retained_count - 1;
        if n != last {
            self.retained.insert(n, self.retained_record(last)?);
        }
        self.retained.remove(&last);
        self.retained_count = last;
        self.head.retained_count -= 1;
        Ok(())
    }

    /// Removes every retained record that `predicate` selects, in one pass
    /// from the end, so each removal's moved last record is already checked.
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    pub fn remove_retained_where(
        &mut self,
        predicate: impl Fn(RetainedBookRecord) -> bool,
    ) -> Result<()> {
        for n in (0..self.retained_count).rev() {
            if predicate(self.retained_record(n)?) {
                self.remove_retained(n)?;
            }
        }
        Ok(())
    }

    pub fn len(&self) -> Result<usize> {
        (if self.preserve_boosts {
            self.head.state_len_at(
                self.history_edit
                    .as_ref()
                    .map_or(self.old_header_len, |e| e.header_len),
            )
        } else {
            self.head.state_len()
        })
        .map(|n| n + 1 + self.retained_count * RetainedBookRecord::LEN + self.group_len())
        .map_err(|_| status::FULL)
    }

    /// The state length with room for each in-flight deploy's failure. A
    /// recorded deploy's failure keeps its record for the original backing
    /// (M B5, B14), so it needs a failed entry beside that record.
    pub fn reserved_len(&self) -> Result<usize> {
        let recorded = self.head.deploying as usize;
        self.head
            .state_len_at(MAX_BENCHMARK_HEADER)
            .map_err(|_| status::FULL)?
            .checked_add(1 + self.retained_count * RetainedBookRecord::LEN + self.group_len())
            .ok_or(status::FULL)?
            .checked_add(
                recorded
                    .checked_mul(FailedDeploy::LEN)
                    .ok_or(status::FULL)?,
            )
            .ok_or(status::FULL)
    }

    fn recovery_values(&self) -> [u8; book::BOOSTS_LEN - CALLBACK_CONTROL] {
        let mut encoded = [0; book::BOOSTS_LEN - CALLBACK_CONTROL];
        let values = &mut encoded;
        values[0..4].copy_from_slice(&self.head.deploying.to_le_bytes());
        values[4..8].copy_from_slice(&self.head.offers.to_le_bytes());
        values[8..12].copy_from_slice(&self.head.seller_root.to_le_bytes());
        values[12..16].copy_from_slice(&self.head.expiry_root.to_le_bytes());
        values[16..32].copy_from_slice(&self.head.liabilities.to_le_bytes());
        values[32..36].copy_from_slice(&self.head.failed.to_le_bytes());
        values[36..40].copy_from_slice(&self.head.retained_count.to_le_bytes());
        values[40..44].copy_from_slice(&self.head.group_count.to_le_bytes());
        encoded
    }

    /// FullReplace requires one raw state copy. Copy retained record blocks
    /// in bulk, then overwrite touched records; building byte-diff ranges
    /// first would spend the callback's recovery budget on unused patches.
    fn full(mut self) -> Result<Vec<u8>> {
        let common_offers = self.old_offers.min(self.head.offers);
        let prefix = 1 + self.old_header_len + common_offers as usize * OFFER_LEN;
        let mut full = if let Some(working) = self.working.take() {
            working
        } else {
            let mut full = Vec::with_capacity(self.len()?);
            full.extend_from_slice(&self.raw[..prefix]);
            for (&n, record) in self.records.range(..common_offers) {
                let at = 1 + self.old_header_len + n as usize * OFFER_LEN;
                let stored = &mut full[at..at + OFFER_LEN];
                stored[..OFFER_DATA].copy_from_slice(&record[..OFFER_DATA]);
                if stored[OFFER_DATA..] != record[OFFER_DATA..] {
                    stored[OFFER_DATA..].copy_from_slice(&record[OFFER_DATA..]);
                }
            }
            for n in self.old_offers..self.head.offers {
                full.extend_from_slice(self.record(n)?);
            }
            full
        };
        if let Some(edit) = &self.history_edit {
            let mut control = self.head.encode_control();
            if edit.lazy {
                let magic = if self.indexed {
                    self.indexed_magic()
                } else {
                    book::LAZY_MAGIC
                };
                control[..4].copy_from_slice(&magic);
            }
            if edit.header_len == self.old_header_len
                && edit.patches.iter().all(|(_, old, new)| *old == new.len())
            {
                // Same-size current-key patch: the host requires one full
                // output copy, not a second copy of untouched history.
                full[1..1 + book::BOOSTS_LEN].copy_from_slice(&control);
                for (offset, _, bytes) in &edit.patches {
                    full[1 + *offset..1 + *offset + bytes.len()].copy_from_slice(bytes);
                }
            } else {
                let header = edit.apply_header(&self.raw[1..], &control);
                let old = 1 + self.old_header_len;
                let new = 1 + edit.header_len;
                let end = full.len();
                if new > old {
                    full.resize(end + new - old, 0);
                    full.copy_within(old..end, new);
                } else if new < old {
                    full.copy_within(old..end, new);
                    full.truncate(end - (old - new));
                }
                full[1..new].copy_from_slice(&header);
            }
        } else if self.preserve_boosts {
            full[1 + CALLBACK_CONTROL..1 + book::BOOSTS_LEN]
                .copy_from_slice(&self.recovery_values());
        } else {
            let header = self.head.encode();
            const CONTROL: usize = 4 + tee_market_api::BookInit::LEN - 32;
            full.splice(
                1 + CONTROL..1 + self.old_header_len,
                header[CONTROL..].iter().copied(),
            );
        }
        let old_end = 1 + self.old_header_len + self.old_offers as usize * OFFER_LEN;
        let new_end = full.len();
        let common_failed = self.old_failed.min(self.head.failed);
        full.extend_from_slice(
            &self.raw[old_end..old_end + common_failed as usize * FailedDeploy::LEN],
        );
        for (&n, failed) in self.failures.range(..common_failed) {
            let at = new_end + n as usize * FailedDeploy::LEN;
            full[at..at + FailedDeploy::LEN].copy_from_slice(&failed.to_bytes());
        }
        for n in self.old_failed..self.head.failed {
            self.failed_at(n)?.encode(&mut full);
        }
        let end = full.len();
        let old_count = self.old_retained;
        let shared = self.retained_count.min(old_count);
        full.extend_from_slice(
            &self.raw[self.retained_at..self.retained_at + shared * RetainedBookRecord::LEN],
        );
        for (&n, &record) in self.retained.range(..shared) {
            let start = end + n * RetainedBookRecord::LEN;
            let mut raw = Vec::with_capacity(RetainedBookRecord::LEN);
            record.write(&mut raw);
            full[start..start + RetainedBookRecord::LEN].copy_from_slice(&raw);
        }
        for n in shared..self.retained_count {
            self.retained_record(n)?.write(&mut full);
        }
        if let Some(e) = &self.group_edit {
            full.extend_from_slice(&self.raw[self.group_at..e.directory_at]);
            full.extend_from_slice(&e.directory);
            full.extend_from_slice(&self.raw[e.directory_at + e.directory_old..e.body_at]);
            full.extend_from_slice(&e.body);
            full.extend_from_slice(&self.raw[e.body_at + e.body_old..self.group_end()]);
        } else {
            full.extend_from_slice(&self.raw[self.group_at..self.group_end()]);
        }
        if let Some(r) = &self.referrals {
            r.append(self.raw, &mut full);
        }
        Ok(full)
    }

    pub fn finish(mut self, input: &MessageInput<'_>, out: Out) -> Result<MessageOutput> {
        if let Some(history) = &self.history {
            self.history_edit = Some(history.edits(&self.head.boosts, self.indexed)?);
        }
        let recorded = u32::read(&self.raw[1 + book::DEPLOYING..]);
        let was_reserved = self
            .raw
            .len()
            .checked_add(MAX_BENCHMARK_HEADER - self.old_header_len)
            .ok_or(status::FULL)?
            .checked_add(
                (recorded as usize)
                    .checked_mul(FailedDeploy::LEN)
                    .ok_or(status::FULL)?,
            )
            .ok_or(status::FULL)?;
        let actual = self.len()?;
        if actual > MAX_STATE && actual > self.raw.len() {
            return Err(status::FULL);
        }
        let reserved = self.reserved_len()?;
        if reserved > MAX_STATE
            && (reserved > was_reserved
                || input.message.method_id() == tee_market_api::method::MARKET_ORDER)
        {
            return Err(status::FULL);
        }
        if input.required_state_output_mode == StateOutputMode::FullReplace {
            return Ok(out.finish_raw(self.full()?));
        }
        let mut p = common::patch::Builder::new();
        if let Some(edit) = &self.history_edit {
            let mut control = self.head.encode_control();
            if edit.lazy {
                let magic = if self.indexed {
                    self.indexed_magic()
                } else {
                    book::LAZY_MAGIC
                };
                control[..4].copy_from_slice(&magic);
            }
            p.region(1, &self.raw[1..1 + book::BOOSTS_LEN], &control);
            for (offset, old_len, bytes) in &edit.patches {
                p.replace(1 + *offset, *old_len, bytes);
            }
        } else if self.preserve_boosts {
            p.region(
                1 + CALLBACK_CONTROL,
                &self.raw[1 + CALLBACK_CONTROL..1 + book::BOOSTS_LEN],
                &self.recovery_values(),
            );
        } else {
            let header = self.head.encode();
            // `init` is immutable. Keep unchanged large regions separate
            // from the small mutable control fields and AVL links.
            const CONTROL: usize = 4 + tee_market_api::BookInit::LEN - 32;
            p.region(
                1 + CONTROL,
                &self.raw[1 + CONTROL..1 + book::BOOSTS_LEN],
                &header[CONTROL..book::BOOSTS_LEN],
            );
            // The benchmark header grows with actual keys. Patch the
            // current hour, expired/new buckets, and snapshot independently.
            let old = &self.raw[1..1 + self.old_header_len];
            let a = book::boosts_layout(old).map_err(|_| status::MALFORMED)?;
            let b = book::boosts_layout(&header).map_err(|_| status::MALFORMED)?;
            p.region(
                1 + book::BOOSTS_LEN,
                &old[book::BOOSTS_LEN..a.prefix_end],
                &header[book::BOOSTS_LEN..b.prefix_end],
            );
            let (mut i, mut j) = (0, 0);
            while i < a.buckets.len() || j < b.buckets.len() {
                match (a.buckets.get(i), b.buckets.get(j)) {
                    (Some(&(x, start, end)), Some(&(y, next_start, next_end))) if x == y => {
                        p.region(1 + start, &old[start..end], &header[next_start..next_end]);
                        i += 1;
                        j += 1;
                    }
                    (Some(&(x, start, end)), other) if other.is_none_or(|(y, _, _)| x < *y) => {
                        p.replace(1 + start, end - start, &[]);
                        i += 1;
                    }
                    (_, Some(&(_, start, end))) => {
                        let at = a
                            .buckets
                            .get(i)
                            .map_or(a.snapshot_start, |(_, start, _)| *start);
                        p.replace(1 + at, 0, &header[start..end]);
                        j += 1;
                    }
                    _ => unreachable!(),
                }
            }
            p.region(
                1 + a.snapshot_start,
                &old[a.snapshot_start..a.end],
                &header[b.snapshot_start..b.end],
            );
        }
        for (&n, record) in self.records.range(..self.old_offers.min(self.head.offers)) {
            let at = 1 + self.old_header_len + n as usize * OFFER_LEN;
            for (start, end) in [
                (0, OFFER_DATA),
                (OFFER_DATA, book::FUNDS),
                (book::FUNDS, OFFER_LEN - 1),
                (OFFER_LEN - 1, OFFER_LEN),
            ] {
                p.region(
                    at + start,
                    &self.raw[at + start..at + end],
                    &record[start..end],
                );
            }
        }
        let old_end = 1 + self.old_header_len + self.old_offers as usize * OFFER_LEN;
        if self.head.offers < self.old_offers {
            let at = 1 + self.old_header_len + self.head.offers as usize * OFFER_LEN;
            p.replace(
                at,
                (self.old_offers - self.head.offers) as usize * OFFER_LEN,
                &[],
            );
        } else if self.head.offers > self.old_offers {
            let mut new =
                Vec::with_capacity((self.head.offers - self.old_offers) as usize * OFFER_LEN);
            for n in self.old_offers..self.head.offers {
                new.extend_from_slice(self.record(n)?);
            }
            p.replace(old_end, 0, &new);
        }
        for (&n, failed) in self.failures.range(..self.old_failed.min(self.head.failed)) {
            let at = old_end + n as usize * FailedDeploy::LEN;
            p.region(
                at,
                &self.raw[at..at + FailedDeploy::LEN],
                &failed.to_bytes(),
            );
        }
        if self.head.failed < self.old_failed {
            p.replace(
                old_end + self.head.failed as usize * FailedDeploy::LEN,
                (self.old_failed - self.head.failed) as usize * FailedDeploy::LEN,
                &[],
            );
        } else if self.head.failed > self.old_failed {
            let mut new = Vec::with_capacity(
                (self.head.failed - self.old_failed) as usize * FailedDeploy::LEN,
            );
            for n in self.old_failed..self.head.failed {
                self.failed_at(n)?.encode(&mut new);
            }
            p.replace(self.retained_at, 0, &new);
        }
        let old_count = self.old_retained;
        let shared = self.retained_count.min(old_count);
        for (&n, &record) in self.retained.range(..shared) {
            let start = self.retained_at + n * RetainedBookRecord::LEN;
            let mut raw = Vec::with_capacity(RetainedBookRecord::LEN);
            record.write(&mut raw);
            p.region(
                start,
                &self.raw[start..start + RetainedBookRecord::LEN],
                &raw,
            );
        }
        let mut tail = Vec::new();
        for n in shared..self.retained_count {
            self.retained_record(n)?.write(&mut tail);
        }
        p.replace(
            self.retained_at + shared * RetainedBookRecord::LEN,
            (old_count - shared) * RetainedBookRecord::LEN,
            &tail,
        );
        if let Some(e) = self.group_edit {
            p.replace(e.directory_at, e.directory_old, &e.directory);
            p.replace(e.body_at, e.body_old, &e.body);
        }
        if let Some(r) = self.referrals {
            for (at, old, bytes) in r.edits {
                p.replace(at, old, &bytes);
            }
        }
        let patches = p.finish(self.raw).ok_or(status::FULL)?;
        Ok(out.finish_update(StateUpdate::DataPatchList(patches)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::{BTreeMap, BTreeSet};
    use common::testing::{self, Call};
    use tee_market_api::{BookState, Prices, Registration};

    fn offer(n: u32) -> StoredOffer {
        let mut key = [0; 64];
        key[60..].copy_from_slice(&n.to_be_bytes());
        StoredOffer {
            seller_wallet: Address(key),
            provider_id: [b'p'; 32],
            wallet_pubkey: [1; 32],
            registration: Registration {
                miner_pubkey: [2; 32],
                tls_spki_sha256: [3; 32],
                platform: 2,
                release_id: [4; 32],
                issued_at: 0,
                expires_at: 10_000,
            },
            rates_sha256: crate::tests::single_rates(
                Prices {
                    input: 2,
                    cached: 1,
                    write_short: 2,
                    write_long: 2,
                    output: 3,
                },
                4,
            )
            .digest(),
            provider: alloc::vec![b'p'; tee_market_api::MAX_PROVIDER],
            signed_at: 1,
            offer_sig: [5; 64],
            expires_at: 2_000 + u64::from(n % 7),
            funds: 1_000 + u128::from(n),
            eligible: false,
            stored_at: 0,
            slot_backing: 0,
            remaining_slots: 0,
            replay_horizon: 0,
            protected: None,
        }
    }

    fn raw(n: u32) -> Vec<u8> {
        let mut b = crate::tests::book(&crate::tests::ready());
        b.offers = (0..n).map(offer).collect();
        let mut raw = alloc::vec![ROLE_BOOK];
        b.encode(&mut raw);
        raw
    }

    fn validate(state: &State<'_>, expected: &BTreeMap<(Address, Vec<u8>), StoredOffer>) {
        fn tree(
            s: &State<'_>,
            n: u32,
            parent: u32,
            index: usize,
            seen: &mut BTreeSet<u32>,
        ) -> (u32, Vec<u32>) {
            if n == NONE {
                return (0, Vec::new());
            }
            assert!(seen.insert(n), "cycle or shared child");
            let links = s.links(n, index).unwrap();
            assert_eq!(links.parent, parent);
            let (lh, mut order) = tree(s, links.left, n, index, seen);
            order.push(n);
            let (rh, right) = tree(s, links.right, n, index, seen);
            order.extend(right);
            assert_eq!(links.height, 1 + lh.max(rh));
            assert!(lh.abs_diff(rh) <= 1);
            assert_eq!(
                links.one_seller,
                index == EXPIRY_INDEX
                    && order
                        .iter()
                        .all(|&other| s.seller(other).unwrap() == s.seller(n).unwrap())
            );
            (links.height, order)
        }
        for index in [SELLER_INDEX, EXPIRY_INDEX] {
            let mut seen = BTreeSet::new();
            let (_, order) = tree(state, state.root(index), NONE, index, &mut seen);
            assert_eq!(seen.len(), expected.len());
            assert!(order
                .windows(2)
                .all(|w| state.compare(w[0], w[1], index).unwrap() == Ordering::Less));
        }
        assert_eq!(state.liabilities, expected.values().map(|o| o.funds).sum());
        for ((seller, provider), offer) in expected {
            let n = state.find(*seller, provider).unwrap().unwrap();
            assert_eq!(state.offer(n).unwrap(), *offer);
        }
        let earliest = expected.values().min_by(|a, b| {
            (a.expires_at, a.seller_wallet, &a.provider_id).cmp(&(
                b.expires_at,
                b.seller_wallet,
                &b.provider_id,
            ))
        });
        assert_eq!(
            state
                .earliest_expired(u64::MAX, None)
                .unwrap()
                .map(|n| state.seller(n).unwrap()),
            earliest.map(|o| o.seller_wallet)
        );
    }

    #[test]
    fn avl_edits_and_dense_relocation_preserve_both_indexes_and_patches() {
        let mut raw = raw(0);
        let mut expected = BTreeMap::new();
        let mut random = 0x8e97_36a4u32;
        for step in 0..1_200 {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let mut offer = offer(random % 17);
            offer.provider_id = [b'a' + (random % 7) as u8; 32];
            offer.expires_at += u64::from(random % 1_000);
            let key = (offer.seller_wallet, offer.provider_id.to_vec());
            let mut s = State::open(&raw).unwrap();
            if step % 2 == 1 {
                s.enable_full_replace();
            }
            if let Some(n) = s.find(key.0, &key.1).unwrap() {
                if step % 3 == 0 {
                    let expected = expected.remove(&key).unwrap();
                    assert_eq!(s.offer(n).unwrap(), expected);
                    assert_eq!(
                        s.remove(n).unwrap(),
                        OfferSummary {
                            seller_wallet: expected.seller_wallet,
                            provider: expected.provider_id.to_vec(),
                            signed_at: expected.signed_at,
                            replay_horizon: expected.replay_horizon,
                            funds: expected.funds,
                            eligible: expected.eligible,
                        }
                    );
                } else {
                    s.replace(n, offer.clone()).unwrap();
                    expected.insert(key, offer);
                }
            } else {
                s.insert(offer.clone()).unwrap();
                expected.insert(key, offer);
            }
            validate(&s, &expected);
            let mut c = Call::new(
                common::avm(crate::tests::me()),
                avm_contract_sdk::Caller::Internal(common::avm(crate::tests::wallet(3))),
                0,
                Vec::new(),
                1_000,
            );
            c.mode = if step % 2 == 0 {
                StateOutputMode::DataPatchList
            } else {
                StateOutputMode::FullReplace
            };
            let encoded = testing::raw_input(&raw, &c);
            let input = avm_contract_sdk::decode_message_input(&encoded).unwrap();
            let out = s.finish(&input, Out::new()).unwrap();
            raw = testing::applied(&raw, &out);
            let snapshot = BookState::from_bytes(&raw[1..]).unwrap();
            assert_eq!(
                snapshot.offers,
                expected.values().cloned().collect::<Vec<_>>()
            );
            validate(&State::open(&raw).unwrap(), &expected);
        }
    }

    #[test]
    fn a_two_thousand_offer_lookup_and_expiry_probe_touch_only_index_paths() {
        let raw = raw(MAX_OFFERS as u32);
        let state = State::open(&raw).unwrap();
        assert_eq!(state.reads.get(), 0, "opening state reads no offer record");
        for n in [0, 999, 1_999, 3_000] {
            state.reads.set(0);
            assert_eq!(
                state
                    .find(offer(n).seller_wallet, &offer(n).provider_id)
                    .unwrap()
                    .is_some(),
                n < MAX_OFFERS as u32
            );
            assert!(state.reads.get() <= 24);
        }
        state.reads.set(0);
        assert_eq!(state.earliest_expired(1_999, None).unwrap(), None);
        assert!(state.reads.get() <= 16);
        state.reads.set(0);
        assert!(state
            .earliest_expired(2_000, Some(offer(0).seller_wallet))
            .unwrap()
            .is_some());
        assert!(state.reads.get() <= 32);
    }

    #[test]
    fn expiry_lookup_skips_a_sellers_entire_expired_cohort() {
        let mut book = crate::tests::book(&raw(0));
        let sender = offer(0).seller_wallet;
        book.offers = (0..MAX_OFFERS as u32)
            .map(|n| {
                let mut offer = offer(n);
                offer.provider_id[..4].copy_from_slice(&n.to_be_bytes());
                if n + 1 == MAX_OFFERS as u32 {
                    offer.expires_at = 2_500;
                } else {
                    offer.seller_wallet = sender;
                    offer.expires_at = 2_000 + u64::from(n % 2);
                }
                offer
            })
            .collect();
        let mut raw = alloc::vec![ROLE_BOOK];
        book.encode(&mut raw);
        let state = State::open(&raw).unwrap();
        assert_eq!(state.earliest_expired(2_001, Some(sender)).unwrap(), None);
        let other = state
            .earliest_expired(2_500, Some(sender))
            .unwrap()
            .unwrap();
        assert_ne!(state.seller(other).unwrap(), sender);
        assert!(state.reads.get() < 90);
    }

    #[test]
    fn a_receive_on_a_full_unordered_book_keeps_every_offer() {
        let mut b = crate::tests::book(&raw(MAX_OFFERS as u32));
        for (n, offer) in b.offers.iter_mut().enumerate() {
            offer.expires_at = 2_000 + (n as u64 * 1_009) % MAX_OFFERS as u64;
        }
        let mut sorted = alloc::vec![ROLE_BOOK];
        b.encode(&mut sorted);
        let mut shuffled = sorted.clone();
        let remap = |n: u32| {
            if n == NONE {
                NONE
            } else {
                n * 1_777 % MAX_OFFERS as u32
            }
        };
        for n in 0..MAX_OFFERS as u32 {
            let from = 1 + book::HEADER_LEN + n as usize * OFFER_LEN;
            let to = 1 + book::HEADER_LEN + remap(n) as usize * OFFER_LEN;
            shuffled[to..to + OFFER_LEN].copy_from_slice(&sorted[from..from + OFFER_LEN]);
            for index in [SELLER_INDEX, EXPIRY_INDEX] {
                let mut links = Links::read(&shuffled[to..to + OFFER_LEN], index);
                links.left = remap(links.left);
                links.right = remap(links.right);
                links.parent = remap(links.parent);
                links.write(&mut shuffled[to..to + OFFER_LEN], index);
            }
        }
        for at in [book::SELLER_ROOT, book::EXPIRY_ROOT] {
            let n = remap(u32::read(&sorted[1 + at..]));
            shuffled[1 + at..1 + at + 4].copy_from_slice(&n.to_le_bytes());
        }
        let expected = b
            .offers
            .iter()
            .map(|o| ((o.seller_wallet, o.provider_id.to_vec()), o.clone()))
            .collect();
        validate(&State::open(&shuffled).unwrap(), &expected);
        let mut c = crate::tests::to(
            crate::tests::wallet(crate::tests::STRANGER),
            tee_market_api::method::RECEIVE,
            alloc::vec::Vec::new(),
            0,
            1_000,
        );
        c.mode = StateOutputMode::DataPatchList;
        let out = crate::tests::call(&shuffled, c);
        crate::tests::within_runtime_caps(&out);
        assert_eq!(out.status_code, 0);
        assert!(out.event_intents.is_empty());
        assert!(out.outbound_intents.is_empty());
        let after = testing::applied(&shuffled, &out);
        let snapshot = crate::tests::book(&after);
        assert_eq!(snapshot.offers.len(), MAX_OFFERS);
        let expected = snapshot
            .offers
            .iter()
            .map(|o| ((o.seller_wallet, o.provider_id.to_vec()), o.clone()))
            .collect();
        validate(&State::open(&after).unwrap(), &expected);
    }
}

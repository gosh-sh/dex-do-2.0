//! Bounded pending receipt journal for the fresh local provider-authority mode.
//! Only the footer and one ticket are patched on native callbacks. Non-callback
//! transitions represent already validated Root governance decisions. Successful
//! provider delivery retires the ticket; no historical witness is retained.
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::{Caller, CanonicalMessage, MessageInput, StatePatch};
use tee_market_api::{
    provider_funding::{
        ProviderDeploymentFunding as Quote, ProviderReserveLedger, ROOT_PROPOSAL_FEE_TRANCHE,
    },
    Address, Decode, Encode, Reader, NACKL_CURRENCY_ID, SHELL_CURRENCY_ID,
};

// Only the physical native account-data limit bounds the number of
// unsettled tickets. Existing governance has no independent open-slot cap.
const MAGIC: &[u8; 4] = b"PJ02";
const FOOT: usize = 30;
const RECORD: usize = 291;
const CAP: usize = (common::MAX_STATE_BYTES - FOOT) / RECORD;
const _: () = assert!(CAP <= u16::MAX as usize);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    Invalid,
    Full,
    Funding,
    Missing,
    WrongStage,
    Unauthorized,
}
type Result<T> = core::result::Result<T, Error>;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Stage {
    Proposal = 1,
    Open,
    Held,
    Deploying,
    Deficit,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observation {
    revision: u64,
}
impl Observation {
    fn valid(self) -> bool {
        self.revision != 0
    }
}
const EMPTY_OBS: Observation = Observation { revision: 0 };
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ticket {
    id: u64,
    attempt: u16,
    stage: Stage,
    proposal: Address,
    provider: Address,
    quote: Quote,
    held: u128,
    observation: Observation,
}
impl Ticket {
    fn handler(self) -> u64 {
        (self.id << 16) | u64::from(self.attempt)
    }
    fn quote_valid(q: Quote) -> bool {
        q.callback_fee == tee_market_api::CALLBACK_FEE
            && q.gross <= ROOT_PROPOSAL_FEE_TRANCHE
            && (ProviderReserveLedger::default()
                .reserve_admission(q, ROOT_PROPOSAL_FEE_TRANCHE)
                .is_ok()
                || (q.init_fee == 0
                    && q.attachment == q.rent_reserve
                    && q.delivery_fee == tee_market_api::DELIVERY_FEE
                    && q.receiver_fuel
                        .checked_add(q.delivery_fee)
                        .and_then(|v| v.checked_add(q.callback_fee))
                        == Some(q.route)
                    && q.attachment.checked_add(q.route) == Some(q.gross)))
    }
    fn valid(self) -> bool {
        let pending = self.stage != Stage::Proposal && self.stage != Stage::Open;
        self.id > 0
            && self.id <= (u64::MAX >> 16)
            && self.attempt > 0
            && self.proposal != self.provider
            && Self::quote_valid(self.quote)
            && match self.stage {
                Stage::Proposal | Stage::Open => self.attempt == 1 && self.held == self.quote.gross,
                Stage::Held => self.held == self.quote.gross,
                Stage::Deploying => self.attempt >= 2 && self.held == 0,
                Stage::Deficit => self.attempt >= 2 && self.held < self.quote.gross,
            }
            && if pending {
                self.observation.valid()
            } else {
                self.observation == EMPTY_OBS
            }
    }
    fn encode(self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RECORD);
        self.id.encode(&mut b);
        self.attempt.encode(&mut b);
        (self.stage as u8).encode(&mut b);
        self.proposal.encode(&mut b);
        self.provider.encode(&mut b);
        for v in [
            self.quote.init_fee,
            self.quote.rent_reserve,
            self.quote.receiver_fuel,
            self.quote.delivery_fee,
            self.quote.callback_fee,
            self.quote.attachment,
            self.quote.route,
            self.quote.gross,
            self.held,
        ] {
            v.encode(&mut b);
        }
        self.observation.revision.encode(&mut b);
        assert_eq!(b.len(), RECORD);
        b
    }
    fn decode(b: &[u8]) -> Result<Self> {
        fn get<T: Decode>(r: &mut Reader<'_>) -> Result<T> {
            r.get().map_err(|_| Error::Invalid)
        }
        let mut r = Reader::new(b);
        let id = get(&mut r)?;
        let attempt = get(&mut r)?;
        let stage = match get::<u8>(&mut r)? {
            1 => Stage::Proposal,
            2 => Stage::Open,
            3 => Stage::Held,
            4 => Stage::Deploying,
            5 => Stage::Deficit,
            _ => return Err(Error::Invalid),
        };
        let proposal = get(&mut r)?;
        let provider = get(&mut r)?;
        let quote = Quote {
            init_fee: get(&mut r)?,
            rent_reserve: get(&mut r)?,
            receiver_fuel: get(&mut r)?,
            delivery_fee: get(&mut r)?,
            callback_fee: get(&mut r)?,
            attachment: get(&mut r)?,
            route: get(&mut r)?,
            gross: get(&mut r)?,
        };
        let held = get(&mut r)?;
        let observation = Observation {
            revision: get(&mut r)?,
        };
        let t = Self {
            id,
            attempt,
            stage,
            proposal,
            provider,
            quote,
            held,
            observation,
        };
        if !r.is_empty() || !t.valid() {
            return Err(Error::Invalid);
        }
        Ok(t)
    }
}
#[derive(Clone, Copy)]
struct Footer {
    count: usize,
    last_id: u64,
    held: u128,
}
impl Footer {
    fn encode(self) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        (self.count as u16).encode(&mut b);
        self.last_id.encode(&mut b);
        self.held.encode(&mut b);
        b
    }
    fn decode(b: &[u8]) -> Result<Self> {
        if b.get(..4) != Some(MAGIC.as_slice()) {
            return Err(Error::Invalid);
        }
        let mut r = Reader::new(&b[4..]);
        let count = usize::from(r.get::<u16>().map_err(|_| Error::Invalid)?);
        let last_id = r.get::<u64>().map_err(|_| Error::Invalid)?;
        let held = r.get::<u128>().map_err(|_| Error::Invalid)?;
        if !r.is_empty()
            || count > CAP
            || last_id > u64::MAX >> 16
            || held > CAP as u128 * ROOT_PROPOSAL_FEE_TRANCHE
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            count,
            last_id,
            held,
        })
    }
}
#[cfg(any(test, feature = "provider-eligibility-prototype"))]
pub(crate) fn initial_footer() -> Vec<u8> {
    Footer {
        count: 0,
        last_id: 0,
        held: 0,
    }
    .encode()
}
#[cfg(feature = "shellnet-hybrid")]
pub(crate) fn has_footer(raw: &[u8]) -> bool {
    Journal::open_borrowed(raw).is_ok()
}

#[cfg(feature = "shellnet-hybrid")]
pub(crate) fn initial_footer_after(last_id: u64) -> Option<Vec<u8>> {
    (last_id <= u64::MAX >> 16).then(|| {
        Footer {
            count: 0,
            last_id,
            held: 0,
        }
        .encode()
    })
}

struct Journal<'a> {
    raw: &'a [u8],
    start: usize,
    footer: Footer,
}
impl<'a> Journal<'a> {
    // Called only for a state already migrated to this prototype footer by
    // trusted code; absence is never interpreted as an empty journal.
    fn open_borrowed(raw: &'a [u8]) -> Result<Self> {
        if raw.len() > common::MAX_STATE_BYTES {
            return Err(Error::Full);
        }
        let at = raw.len().checked_sub(FOOT).ok_or(Error::Invalid)?;
        let footer = Footer::decode(&raw[at..])?;
        let start = at
            .checked_sub(footer.count * RECORD)
            .ok_or(Error::Invalid)?;
        Ok(Self { raw, start, footer })
    }
    #[cfg(test)]
    fn open(raw: &'a [u8]) -> Result<Self> {
        let v = Self::open_borrowed(raw)?;
        let footer = v.footer;
        // Full test oracle for all produced ticket invariants, aggregate
        // hold and sorted IDs; production uses borrowed persisted layout.
        let mut previous = 0;
        let mut held = 0u128;
        let mut accepted = Vec::new();
        for i in 0..footer.count {
            let t = v.at(i)?;
            if t.id <= previous || t.id > footer.last_id {
                return Err(Error::Invalid);
            }
            previous = t.id;
            held = held.checked_add(t.held).ok_or(Error::Invalid)?;
            if !matches!(t.stage, Stage::Proposal | Stage::Open) {
                if accepted.contains(&t.provider) {
                    return Err(Error::Invalid);
                }
                accepted.push(t.provider);
            }
        }
        if held != footer.held {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
    fn at(&self, i: usize) -> Result<Ticket> {
        if i >= self.footer.count {
            return Err(Error::Missing);
        }
        let at = self.start + i * RECORD;
        Ticket::decode(&self.raw[at..at + RECORD])
    }
    fn locate(&self, id: u64) -> Result<(usize, Ticket)> {
        let mut lo = 0;
        let mut hi = self.footer.count;
        while lo < hi {
            let m = (lo + hi) / 2;
            // Sorted, canonical persisted IDs were validated during import
            // and every state write. Bound-check the footer and read only
            // each indexed key; fully decode the single matched ticket.
            let at = self.start + m * RECORD;
            let key = u64::from_le_bytes(
                self.raw[at..at + 8]
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            );
            if key < id {
                lo = m + 1
            } else {
                hi = m
            }
        }
        let t = self.at(lo)?;
        if t.id != id || t.id > self.footer.last_id || t.held > self.footer.held {
            return Err(Error::Missing);
        }
        Ok((lo, t))
    }
    fn patch(
        &self,
        index: usize,
        old: Option<Ticket>,
        new: Option<Ticket>,
    ) -> Result<Vec<StatePatch>> {
        let mut f = self.footer;
        f.held = f
            .held
            .checked_sub(old.map_or(0, |t| t.held))
            .and_then(|v| v.checked_add(new.map_or(0, |t| t.held)))
            .ok_or(Error::Invalid)?;
        match (old, new) {
            (None, Some(t)) => {
                f.count += 1;
                f.last_id = t.id
            }
            (Some(_), None) => f.count -= 1,
            (Some(a), Some(b)) if a.id == b.id => {}
            _ => return Err(Error::Invalid),
        }
        let new_len = self.raw.len() + f.count * RECORD - self.footer.count * RECORD;
        if f.count > CAP || new_len > common::MAX_STATE_BYTES {
            return Err(Error::Full);
        }
        if new.is_some_and(|t| !t.valid()) {
            return Err(Error::Invalid);
        }
        let mut p = common::patch::Builder::new();
        p.replace(
            self.start + index * RECORD,
            old.map_or(0, |_| RECORD),
            &new.map_or_else(Vec::new, Ticket::encode),
        );
        p.region(
            self.raw.len() - FOOT,
            &self.raw[self.raw.len() - FOOT..],
            &f.encode(),
        );
        p.finish(self.raw).ok_or(Error::Full)
    }
    // All available values are Root's actual free-shell balance after rent
    // and existing outgoing obligations (not a caller parameter in production).
    fn reserve(
        &self,
        id: u64,
        proposal: Address,
        provider: Address,
        q: Quote,
        available: u128,
    ) -> Result<Vec<StatePatch>> {
        if id <= self.footer.last_id || id > u64::MAX >> 16 || !Ticket::quote_valid(q) {
            return Err(Error::Invalid);
        }
        if available
            .checked_sub(self.footer.held)
            .is_none_or(|v| v < q.gross)
        {
            return Err(Error::Funding);
        }
        self.patch(
            self.footer.count,
            None,
            Some(Ticket {
                id,
                attempt: 1,
                stage: Stage::Proposal,
                proposal,
                provider,
                quote: q,
                held: q.gross,
                observation: EMPTY_OBS,
            }),
        )
    }
    fn release(&self, id: u64) -> Result<Vec<StatePatch>> {
        let (i, t) = self.locate(id)?;
        if t.stage != Stage::Open {
            return Err(Error::WrongStage);
        }
        self.patch(i, Some(t), None)
    }
    fn accept_first(&self, id: u64, observation: Observation) -> Result<Vec<StatePatch>> {
        let (i, t) = self.locate(id)?;
        if t.stage != Stage::Open || !observation.valid() {
            return Err(Error::WrongStage);
        }
        // Only the pending provider key and stage matter; all other
        // canonical bytes were checked on the actual write. Avoid decoding
        // every quote/identity in a large journal on governance acceptance.
        for j in 0..self.footer.count {
            let at = self.start + j * RECORD;
            let stage = self.raw[at + 10];
            if !(1..=5).contains(&stage) {
                return Err(Error::Invalid);
            }
            if stage >= Stage::Held as u8 && self.raw[at + 75..at + 139] == t.provider.0 {
                return Err(Error::WrongStage);
            }
        }
        self.patch(
            i,
            Some(t),
            Some(Ticket {
                stage: Stage::Held,
                observation,
                ..t
            }),
        )
    }
    #[cfg(test)]
    fn begin(&self, id: u64, available: u128) -> Result<(u64, Quote, Vec<StatePatch>)> {
        let (i, t) = self.locate(id)?;
        if t.stage != Stage::Held {
            return Err(Error::WrongStage);
        }
        if available < self.footer.held {
            return Err(Error::Funding);
        }
        let next = Ticket {
            attempt: t.attempt.checked_add(1).ok_or(Error::Full)?,
            stage: Stage::Deploying,
            held: 0,
            ..t
        };
        Ok((
            next.handler(),
            next.quote,
            self.patch(i, Some(t), Some(next))?,
        ))
    }
    #[cfg(test)]
    fn replenish(&self, id: u64, available: u128) -> Result<Vec<StatePatch>> {
        let (i, t) = self.locate(id)?;
        if t.stage != Stage::Deficit {
            return Err(Error::WrongStage);
        }
        if available
            .checked_sub(self.footer.held)
            .is_none_or(|v| v < t.quote.gross - t.held)
        {
            return Err(Error::Funding);
        }
        self.patch(
            i,
            Some(t),
            Some(Ticket {
                held: t.quote.gross,
                stage: Stage::Held,
                ..t
            }),
        )
    }
    // Native receipt only. Handler is bound to the exact pending attempt and
    // immutable expected full sender; ordinary message data cannot acknowledge.
    // Proposal failure may return NACKL; this model never touches its custody.
    fn callback(&self, input: &MessageInput<'_>, available: u128) -> Result<Vec<StatePatch>> {
        let (CanonicalMessage::Internal(m), Caller::Internal(sender)) =
            (input.message, input.caller)
        else {
            return Err(Error::Unauthorized);
        };
        let h = m.callback.ok_or(Error::Unauthorized)?;
        if !input.message.is_callback()
            || m.source != sender
            || h.cause_address != input.destination
            || h.cause_msg_hash == [0; 32]
            || !m.body.is_empty()
        {
            return Err(Error::Unauthorized);
        }
        let (i, t) = self.locate(m.method_id >> 16)?;
        if t.handler() != m.method_id {
            return Err(Error::Unauthorized);
        }
        let expected = match t.stage {
            Stage::Proposal => t.proposal,
            Stage::Deploying => t.provider,
            _ => return Err(Error::WrongStage),
        };
        if common::addr(sender) != expected {
            return Err(Error::Unauthorized);
        }
        if m.extra.iter().any(|e| {
            e.currency_id != SHELL_CURRENCY_ID
                && !(t.stage == Stage::Proposal && e.currency_id == NACKL_CURRENCY_ID)
        }) {
            return Err(Error::Invalid);
        }
        let returned = common::amount_of(m.extra, SHELL_CURRENCY_ID);
        if available > common::amount_of(input.extra, SHELL_CURRENCY_ID) {
            return Err(Error::Funding);
        }
        if h.status_code == 0 && !m.extra.is_empty() {
            return Err(Error::Invalid);
        }
        match (t.stage, h.status_code) {
            (Stage::Proposal, 0) => self.patch(
                i,
                Some(t),
                Some(Ticket {
                    stage: Stage::Open,
                    ..t
                }),
            ),
            (Stage::Proposal, _) => self.patch(i, Some(t), None),
            (Stage::Deploying, 0) => self.patch(i, Some(t), None),
            (Stage::Deploying, _) => {
                let held = returned
                    .min(t.quote.gross)
                    .min(available.saturating_sub(self.footer.held));
                self.patch(
                    i,
                    Some(t),
                    Some(Ticket {
                        stage: if held == t.quote.gross {
                            Stage::Held
                        } else {
                            Stage::Deficit
                        },
                        held,
                        ..t
                    }),
                )
            }
            _ => Err(Error::WrongStage),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use avm_contract_sdk::{decode_message_input, StateOutputMode};
    use common::{
        avm,
        testing::{self, Call},
    };
    use tee_market_api::{k1, provider_funding::first_admission_funding, FEE_UNIT};
    const BAL: u128 = CAP as u128 * ROOT_PROPOSAL_FEE_TRANCHE;
    fn root() -> Address {
        k1::mining_root(&testing::shared())
    }
    fn proposal(id: u64) -> Address {
        let terms = tee_market_api::MiningVoteInit {
            root_account: testing::shared().root_account,
            initial_ballot: Some(tee_market_api::InitialBallot {
                request_id: id,
                wallet_key: [3; 32],
                choice: tee_market_api::CHOICE_YES,
                amount: 1,
            }),
            ids: testing::shared().ids,
            endpoint: alloc::format!("https://provider-{id}.example/v1").into_bytes(),
            action: tee_market_api::ACTION_ADMIT,
            closes_at: 123 + tee_market_api::VOTE_PERIOD_S,
        };
        k1::mining_vote(&root(), &crate::mining_vote_code().package_id, id, &terms)
    }
    fn provider(id: u64) -> Address {
        let mut key = [4; 32];
        key[..8].copy_from_slice(&id.to_le_bytes());
        k1::provider_eligibility(
            &root(),
            &tee_market_api::provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
            &key,
        )
    }
    fn quote() -> Quote {
        first_admission_funding(160, 86400, 1, FEE_UNIT, false, true).unwrap()
    }
    fn obs() -> Observation {
        Observation { revision: 1 }
    }
    fn start() -> Vec<u8> {
        let mut b = vec![7; 128];
        b.extend(initial_footer());
        b
    }
    fn apply(raw: &[u8], p: Vec<StatePatch>) -> Vec<u8> {
        assert!(p.len() <= 6);
        assert!(p.iter().map(|p| p.new_bytes.len()).sum::<usize>() <= RECORD + FOOT);
        assert!(p
            .iter()
            .all(|p| p.offset as usize >= Journal::open(raw).unwrap().start));
        let next = testing::apply(raw, &p);
        Journal::open(&next).unwrap();
        next
    }
    // Build an ordinary VM ABI callback frame from the shared test-only call
    // encoder. Decode through the real SDK, not a manually constructed
    // MessageInput. No runtime is simulated or account authority created here.
    pub(super) fn callback_frame(
        raw: &[u8],
        from: Address,
        handler: u64,
        status: u32,
        returned: Vec<(u32, u128)>,
    ) -> Vec<u8> {
        let mut c = Call::new(
            avm(root()),
            Caller::Internal(avm(from)),
            handler,
            vec![],
            123,
        );
        c.value = returned;
        c.balance = vec![(SHELL_CURRENCY_ID, BAL)];
        c.mode = StateOutputMode::DataPatchList;
        let mut bytes = testing::raw_input(raw, &c);
        let len_at = 260 + 2 + 20 * c.balance.len() + 4 + raw.len();
        let msg_at = len_at + 4;
        let old = u32::from_le_bytes(bytes[len_at..msg_at].try_into().unwrap());
        bytes[msg_at + 1] = 1;
        let mut header = vec![0x31; 32];
        header.extend_from_slice(&root().0);
        header.extend_from_slice(&status.to_le_bytes());
        bytes[len_at..msg_at].copy_from_slice(&(old + header.len() as u32).to_le_bytes());
        bytes.splice(msg_at + 176..msg_at + 176, header);
        bytes
    }
    fn cb(
        raw: &[u8],
        from: Address,
        handler: u64,
        status: u32,
        returned: Vec<(u32, u128)>,
        available: u128,
    ) -> Result<Vec<StatePatch>> {
        let bytes = callback_frame(raw, from, handler, status, returned);
        let input = decode_message_input(&bytes).unwrap();
        let fast = Journal::open_borrowed(input.state)?.callback(&input, available);
        assert_eq!(
            fast,
            Journal::open(input.state)?.callback(&input, available)
        );
        fast
    }
    fn reserve(raw: &[u8], id: u64, provider_id: u64) -> Vec<u8> {
        apply(
            raw,
            Journal::open(raw)
                .unwrap()
                .reserve(id, proposal(id), provider(provider_id), quote(), BAL)
                .unwrap(),
        )
    }
    fn opened(raw: &[u8], id: u64) -> Vec<u8> {
        apply(
            raw,
            cb(raw, proposal(id), (id << 16) | 1, 0, vec![], BAL).unwrap(),
        )
    }
    fn accepted(raw: &[u8], id: u64) -> Vec<u8> {
        apply(
            raw,
            Journal::open(raw).unwrap().accept_first(id, obs()).unwrap(),
        )
    }
    fn begin(raw: &[u8], id: u64) -> (u64, Vec<u8>) {
        let (h, q, p) = Journal::open(raw).unwrap().begin(id, BAL).unwrap();
        assert_eq!(q, quote());
        (h, apply(raw, p))
    }
    #[test]
    fn proposal_reserve_creation_and_reject_release_once() {
        let s = start();
        assert!(matches!(
            Journal::open(&s).unwrap().reserve(
                1,
                proposal(1),
                provider(1),
                quote(),
                quote().gross - 1
            ),
            Err(Error::Funding)
        ));
        let s = reserve(&s, 1, 1);
        let s = reserve(&s, 2, 2);
        assert_eq!(Journal::open(&s).unwrap().footer.held, 2 * quote().gross);
        let s = apply(
            &s,
            cb(
                &s,
                proposal(1),
                65537,
                63,
                vec![(NACKL_CURRENCY_ID, 123), (SHELL_CURRENCY_ID, 10)],
                BAL,
            )
            .unwrap(),
        );
        assert_eq!(Journal::open(&s).unwrap().footer.held, quote().gross);
        assert!(matches!(
            cb(&s, proposal(1), 65537, 63, vec![], BAL),
            Err(Error::Missing)
        ));
        assert!(matches!(
            Journal::open(&s)
                .unwrap()
                .reserve(1, proposal(1), provider(1), quote(), BAL),
            Err(Error::Invalid)
        ));
        let s = opened(&s, 2);
        assert!(matches!(
            cb(&s, proposal(2), 131073, 0, vec![], BAL),
            Err(Error::WrongStage)
        ));
        let s = apply(&s, Journal::open(&s).unwrap().release(2).unwrap());
        assert_eq!(Journal::open(&s).unwrap().footer.held, 0);
        // No NACKL custody or other legacy state changes in any patch.
        assert_eq!(&s[..128], &[7; 128]);
    }
    #[test]
    fn accepted_failure_retains_original_revision_and_actual_reserve() {
        let s = opened(&reserve(&start(), 1, 1), 1);
        let s = accepted(&s, 1);
        let (h, s) = begin(&s, 1);
        assert_eq!(h, 65538);
        assert!(matches!(
            Journal::open(&s).unwrap().begin(1, BAL),
            Err(Error::WrongStage)
        ));
        assert!(matches!(
            cb(&s, provider(2), h, 0, vec![], BAL),
            Err(Error::Unauthorized)
        ));
        let s = reserve(&s, 2, 2);
        let retained = quote().gross - tee_market_api::INIT_FEE;
        let s = apply(
            &s,
            cb(
                &s,
                provider(1),
                h,
                63,
                vec![(SHELL_CURRENCY_ID, retained)],
                BAL,
            )
            .unwrap(),
        );
        let j = Journal::open(&s).unwrap();
        let (_, t) = j.locate(1).unwrap();
        assert_eq!(
            (t.stage, t.held, t.observation),
            (Stage::Deficit, retained, obs())
        );
        assert_eq!(j.footer.held, quote().gross + retained);
        assert!(matches!(
            j.replenish(1, 2 * quote().gross - 1),
            Err(Error::Funding)
        ));
        let s = apply(&s, j.replenish(1, 2 * quote().gross).unwrap());
        let (h2, s) = begin(&s, 1);
        assert_ne!(h, h2);
        assert!(matches!(
            cb(&s, provider(1), h, 0, vec![], BAL),
            Err(Error::Unauthorized)
        ));
        let s = apply(&s, cb(&s, provider(1), h2, 0, vec![], BAL).unwrap());
        let j = Journal::open(&s).unwrap();
        assert!(matches!(j.locate(1), Err(Error::Missing)));
        assert_eq!(j.footer.count, 1);
        assert_eq!(j.footer.held, quote().gross);
        assert!(matches!(
            cb(&s, provider(1), h2, 0, vec![], BAL),
            Err(Error::Missing)
        ));
    }
    #[test]
    fn distinct_inflight_attempts_and_native_frame_validation() {
        let s = opened(&reserve(&start(), 1, 1), 1);
        let s = accepted(&s, 1);
        let (h, s) = begin(&s, 1);
        let s = opened(&reserve(&s, 2, 1), 2);
        assert!(matches!(
            Journal::open(&s).unwrap().accept_first(2, obs()),
            Err(Error::WrongStage)
        ));
        let bytes = callback_frame(&s, provider(1), h, 0, vec![]);
        let input = decode_message_input(&bytes).unwrap();
        assert!(input.message.is_callback());
        let mut ordinary = Call::new(
            avm(root()),
            Caller::Internal(avm(provider(1))),
            h,
            vec![],
            123,
        );
        ordinary.balance = vec![(SHELL_CURRENCY_ID, BAL)];
        let b = testing::raw_input(&s, &ordinary);
        let i = decode_message_input(&b).unwrap();
        assert!(matches!(
            Journal::open(&s).unwrap().callback(&i, BAL),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            cb(&s, provider(1), h, 0, vec![(SHELL_CURRENCY_ID, 1)], BAL),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            cb(&s, provider(1), h, 63, vec![(NACKL_CURRENCY_ID, 1)], BAL),
            Err(Error::Invalid)
        ));
        // Returned value may cover less than the nominal failed transfer.
        let s = apply(
            &s,
            cb(
                &s,
                provider(1),
                h,
                63,
                vec![(SHELL_CURRENCY_ID, quote().gross)],
                quote().gross + 1,
            )
            .unwrap(),
        );
        let j = Journal::open(&s).unwrap();
        assert_eq!(j.locate(1).unwrap().1.held, 1);
        assert_eq!(j.footer.held, quote().gross + 1);
    }
    #[test]
    fn maximum_journal_on_near_limit_legal_root_prefix_is_bounded_patch() {
        use crate::{vote::Listed, MiningRoot};
        let sample = 64usize;
        let shared = testing::shared();
        let c = Call::new(
            avm(root()),
            Caller::Internal(avm(k1::multisig(&shared))),
            0,
            testing::envelope(
                shared.ids.packages.mining_root,
                shared.gosh,
                k1::MINING_ROOT_SALT,
                &k1::shared_init(&shared),
            ),
            123,
        );
        let initialized = testing::state(&testing::init::<MiningRoot>(c));
        let mut state = crate::tests::legacy_initialized_state(&initialized);
        let raw = state.to_bytes();
        let window = Listed {
            endpoint: [1; 32],
            admitted_epoch: 1000,
            admitted_at: 100,
            removed: Some((2000, 200)),
        };
        let count = (common::MAX_STATE_BYTES - raw.len() - FOOT - sample * RECORD)
            / window.to_bytes().len();
        for n in 0..count {
            let mut w = window.clone();
            w.endpoint[..8].copy_from_slice(&(n as u64).to_le_bytes());
            state.votes.listed.push(w);
        }
        let prefix = state.to_bytes();
        let mut s = prefix.clone();
        s.extend(initial_footer());
        // A lawful append of 64 tickets still fits the account-data bound.
        for id in 1..=sample as u64 {
            s = reserve(&s, id, id);
        }
        assert!(s.len() > common::MAX_STATE_BYTES - 100);
        assert!(s.len() <= common::MAX_STATE_BYTES);
        let j = Journal::open(&s).unwrap();
        assert!(matches!(
            j.reserve(
                sample as u64 + 1,
                proposal(100),
                provider(100),
                quote(),
                BAL
            ),
            Err(Error::Full)
        ));
        let id = sample as u64 / 2;
        let s = opened(&s, id);
        let s = accepted(&s, id);
        let (h, s) = begin(&s, id);
        let p = cb(&s, provider(id), h, 0, vec![], BAL).unwrap();
        let s = apply(&s, p);
        let j = Journal::open(&s).unwrap();
        assert!(matches!(j.locate(id), Err(Error::Missing)));
        assert_eq!(j.footer.count, sample - 1);
        assert_eq!(j.footer.held, (sample as u128 - 1) * quote().gross);
        assert_eq!(&s[..prefix.len()], prefix.as_slice());
    }
    #[test]
    fn more_than_sixty_four_pending_tickets_use_only_physical_state_capacity() {
        let prefix = vec![0x31; 2000];
        let count = (common::MAX_STATE_BYTES - prefix.len() - FOOT) / RECORD;
        assert!(count > 64);
        let mut raw = prefix.clone();
        let q = quote();
        for n in 1..=count as u64 {
            raw.extend(
                Ticket {
                    id: n,
                    attempt: 1,
                    stage: Stage::Proposal,
                    proposal: proposal(n),
                    provider: provider(n),
                    quote: q,
                    held: q.gross,
                    observation: EMPTY_OBS,
                }
                .encode(),
            );
        }
        let held = count as u128 * q.gross;
        raw.extend(
            Footer {
                count,
                last_id: count as u64,
                held,
            }
            .encode(),
        );
        let j = Journal::open(&raw).unwrap();
        assert_eq!(
            j.locate((count / 2) as u64).unwrap().1.id,
            (count / 2) as u64
        );
        assert!(matches!(
            j.reserve(
                count as u64 + 1,
                proposal(count as u64 + 1),
                provider(count as u64 + 1),
                q,
                held + q.gross
            ),
            Err(Error::Full)
        ));
        assert_eq!(&raw[..prefix.len()], prefix.as_slice());
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[path = "provider_journal_shadow.rs"]
mod shadow;
#[cfg(feature = "provider-eligibility-prototype")]
pub(crate) use shadow::read_admission;

#[cfg(feature = "provider-eligibility-prototype")]
pub(crate) fn shadow_process(
    input: &MessageInput<'_>,
    minted: &mut u128,
) -> common::Result<avm_contract_sdk::MessageOutput> {
    shadow::process(input, minted)
}

#[cfg(feature = "shellnet-hybrid")]
pub(crate) use shadow::shellnet_bootstrap_provider;

//! Local first-admission funding model. Account creation is a separate native
//! obligation earmarked from the existing Root fee share; no new surcharge,
//! NACKL custody or reward amount funds it.
//! No reserve/horizon is selected here until actual native measurements and
//! an operational rent policy are approved.
use crate::{CALLBACK_FEE, DELIVERY_FEE, FEE_UNIT, INIT_FEE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderDeploymentFunding {
    pub init_fee: u128,
    pub rent_reserve: u128,
    pub receiver_fuel: u128,
    pub delivery_fee: u128,
    pub callback_fee: u128,
    /// Value attached to the native deploy: one Init fee and retained rent.
    pub attachment: u128,
    /// Separate debit/reserve for delivery, execution and optional callback.
    pub route: u128,
    /// Gross caller liquidity; not the final amount consumed by execution.
    pub gross: u128,
}

/// All inputs are native base units, bytes and seconds. `byte_second_price`
/// is the native storage profile; AVM 1.2 currently uses one raw base unit.
/// The result conservatively accounts for the specified chargeable route.
/// Successful unused FUEL follows the native receiver-credit rule, not a new
/// refund policy. Re-admission is an ordinary update of the same account and
/// must not use this one-time creation quote again.
pub fn first_admission_funding(
    charged_bytes: u64,
    rent_seconds: u64,
    byte_second_price: u128,
    receiver_fuel: u128,
    chargeable_delivery: bool,
    callback: bool,
) -> Option<ProviderDeploymentFunding> {
    let rent_reserve = u128::from(charged_bytes)
        .checked_mul(u128::from(rent_seconds))?
        .checked_mul(byte_second_price)?;
    let delivery_fee = if chargeable_delivery { DELIVERY_FEE } else { 0 };
    let callback_fee = if callback { CALLBACK_FEE } else { 0 };
    let attachment = INIT_FEE.checked_add(rent_reserve)?;
    let route = receiver_fuel
        .checked_add(delivery_fee)?
        .checked_add(callback_fee)?;
    let gross = attachment.checked_add(route)?;
    Some(ProviderDeploymentFunding {
        init_fee: INIT_FEE,
        rent_reserve,
        receiver_fuel,
        delivery_fee,
        callback_fee,
        attachment,
        route,
        gross,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FEE_UNIT;

    #[test]
    fn creation_and_storage_are_separate_native_amounts() {
        // Illustrative 160 charged bytes, not a measured contract size.
        let same = first_admission_funding(160, 86400, 1, FEE_UNIT, false, false).unwrap();
        assert_eq!(same.init_fee, 10 * FEE_UNIT);
        assert_eq!(same.rent_reserve, 13_824_000);
        assert_eq!(same.attachment, 10_013_824_000);
        assert_eq!(same.route, FEE_UNIT);
        assert_eq!(same.gross, 11_013_824_000);
        let worst = first_admission_funding(160, 86400, 1, FEE_UNIT, true, true).unwrap();
        assert_eq!(worst.attachment, same.attachment);
        assert_eq!(worst.gross, 13_013_824_000);
    }

    #[test]
    fn overflow_cannot_turn_into_a_smaller_native_quote() {
        assert!(first_admission_funding(u64::MAX, u64::MAX, u128::MAX, 0, true, true).is_none());
        assert!(first_admission_funding(1, 1, 1, u128::MAX, true, true).is_none());
    }
}

/// The owner's agreed source: reserve comes from Root's existing half of the
/// 1000 SHELL commercial proposal fee, without an additional payer deposit.
pub const ROOT_PROPOSAL_FEE_TRANCHE: u128 = crate::PROPOSAL_CREATION_FEE / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveError {
    InvalidQuote,
    NotCovered,
    WrongState,
    Overflow,
}

/// Local transition model. Native activation/callback identities are still
/// authenticated by the future governance transport; this type cannot supply
/// that proof or decide a governance epoch. No new asset transfer on release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReserveState {
    Held,
    InFlight,
    /// A failed native creation may have consumed Init/other fees. Keep the
    /// actual covered part safe and do not treat the provider as activated.
    AwaitingFunding {
        held: u128,
    },
    Activated,
    Released,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AdmissionReserve {
    quote: ProviderDeploymentFunding,
    state: ReserveState,
}
impl AdmissionReserve {
    pub fn quote(&self) -> ProviderDeploymentFunding {
        self.quote
    }
    pub fn state(&self) -> ReserveState {
        self.state
    }
}

/// Aggregate reservation on Root, distinct from all NACKL custody and reward
/// accounting. Every unrelated SHELL expenditure must respect this amount.
/// `available` arguments are actual current native balance *after* separate
/// obligations and required operational rent, before this ledger's hold.
/// Native storage rent is not magically isolated: if it consumes the reserve,
/// activation stays pending until funding is restored. The production
/// transport must bind every ticket to its immutable accepted proposal and
/// exact callback, so duplicate resolution cannot release or spend twice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProviderReserveLedger {
    held: u128,
}
impl ProviderReserveLedger {
    pub fn held(&self) -> u128 {
        self.held
    }
    pub fn unreserved(&self, available: u128) -> Option<u128> {
        available.checked_sub(self.held)
    }

    /// Reserve each potential admission conservatively from the existing fee
    /// at proposal creation. Re-admission, rejection or duplicate no-op later
    /// releases the hold without creating an account or changing the fee.
    pub fn reserve_admission(
        &mut self,
        quote: ProviderDeploymentFunding,
        available: u128,
    ) -> Result<AdmissionReserve, ReserveError> {
        if quote.init_fee != INIT_FEE
            || !matches!(quote.delivery_fee, 0 | DELIVERY_FEE)
            || !matches!(quote.callback_fee, 0 | CALLBACK_FEE)
            || quote.init_fee.checked_add(quote.rent_reserve) != Some(quote.attachment)
            || quote
                .receiver_fuel
                .checked_add(quote.delivery_fee)
                .and_then(|x| x.checked_add(quote.callback_fee))
                != Some(quote.route)
            || quote.attachment.checked_add(quote.route) != Some(quote.gross)
            || quote.gross > ROOT_PROPOSAL_FEE_TRANCHE
        {
            return Err(ReserveError::InvalidQuote);
        }
        let next = self
            .held
            .checked_add(quote.gross)
            .ok_or(ReserveError::Overflow)?;
        if available < next {
            return Err(ReserveError::NotCovered);
        }
        self.held = next;
        Ok(AdmissionReserve {
            quote,
            state: ReserveState::Held,
        })
    }

    /// Rejected or already-created provider: no native Init or refund of the
    /// nonrefundable proposal fee. Its reserved part reverts to the original
    /// free fee balance. No second creation on readmission.
    pub fn release_without_creation(
        &mut self,
        ticket: &mut AdmissionReserve,
    ) -> Result<(), ReserveError> {
        if ticket.state != ReserveState::Held {
            return Err(ReserveError::WrongState);
        }
        self.held = self
            .held
            .checked_sub(ticket.quote.gross)
            .ok_or(ReserveError::WrongState)?;
        ticket.state = ReserveState::Released;
        Ok(())
    }

    /// First accepted admission: only one attempt may use the reserved quote.
    /// Check real balance again immediately before dispatch. Moving the hold
    /// to InFlight corresponds to actually debiting the outgoing native value.
    pub fn begin_creation(
        &mut self,
        ticket: &mut AdmissionReserve,
        available: u128,
    ) -> Result<ProviderDeploymentFunding, ReserveError> {
        if ticket.state != ReserveState::Held {
            return Err(ReserveError::WrongState);
        }
        if available < self.held {
            return Err(ReserveError::NotCovered);
        }
        self.held = self
            .held
            .checked_sub(ticket.quote.gross)
            .ok_or(ReserveError::WrongState)?;
        ticket.state = ReserveState::InFlight;
        Ok(ticket.quote)
    }

    /// Only after the canonical native creation receipt is successful may the
    /// governance layer declare activation. No contract-created reserve refund.
    pub fn creation_succeeded(
        &mut self,
        ticket: &mut AdmissionReserve,
    ) -> Result<(), ReserveError> {
        if ticket.state != ReserveState::InFlight {
            return Err(ReserveError::WrongState);
        }
        ticket.state = ReserveState::Activated;
        Ok(())
    }

    /// Native failure: reserve no more than actually returned and still
    /// available. The caller must use authenticated native receipt balances,
    /// not the originally sent amount; failure may already have burned Init.
    pub fn creation_failed(
        &mut self,
        ticket: &mut AdmissionReserve,
        actual_returned: u128,
        available: u128,
    ) -> Result<(), ReserveError> {
        if ticket.state != ReserveState::InFlight {
            return Err(ReserveError::WrongState);
        }
        let free = self.unreserved(available).unwrap_or(0);
        let covered = actual_returned.min(ticket.quote.gross).min(free);
        self.held = self
            .held
            .checked_add(covered)
            .ok_or(ReserveError::Overflow)?;
        ticket.state = if covered == ticket.quote.gross {
            ReserveState::Held
        } else {
            ReserveState::AwaitingFunding { held: covered }
        };
        Ok(())
    }

    /// Restore the deficit using available, authorized fee-funded operating
    /// balance. This creates no new payer charge and never touches custody.
    /// An insufficient balance leaves the accepted admission pending.
    pub fn replenish(
        &mut self,
        ticket: &mut AdmissionReserve,
        available: u128,
    ) -> Result<(), ReserveError> {
        let ReserveState::AwaitingFunding { held } = ticket.state else {
            return Err(ReserveError::WrongState);
        };
        let needed = ticket
            .quote
            .gross
            .checked_sub(held)
            .ok_or(ReserveError::WrongState)?;
        let next = self
            .held
            .checked_add(needed)
            .ok_or(ReserveError::Overflow)?;
        if available < next {
            return Err(ReserveError::NotCovered);
        }
        self.held = next;
        ticket.state = ReserveState::Held;
        Ok(())
    }
}

#[cfg(test)]
mod reserve_tests {
    use super::*;
    use crate::{FEE_UNIT, PROPOSAL_CREATION_FEE};

    fn quote() -> ProviderDeploymentFunding {
        first_admission_funding(160, 86400, 1, FEE_UNIT, true, true).unwrap()
    }

    #[test]
    fn root_half_covers_first_creation_without_changing_user_fee_or_other_hold() {
        assert_eq!(PROPOSAL_CREATION_FEE, 1000 * FEE_UNIT);
        assert_eq!(ROOT_PROPOSAL_FEE_TRANCHE, 500 * FEE_UNIT);
        let q = quote();
        let mut ledger = ProviderReserveLedger::default();
        let mut first = ledger
            .reserve_admission(q, ROOT_PROPOSAL_FEE_TRANCHE)
            .unwrap();
        let mut second = ledger
            .reserve_admission(q, 2 * ROOT_PROPOSAL_FEE_TRANCHE)
            .unwrap();
        assert_eq!(ledger.held(), 2 * q.gross);
        assert_eq!(
            ledger.unreserved(2 * ROOT_PROPOSAL_FEE_TRANCHE),
            Some(2 * ROOT_PROPOSAL_FEE_TRANCHE - 2 * q.gross)
        );
        // Rejected or previously-created provider releases only its hold.
        ledger.release_without_creation(&mut second).unwrap();
        assert_eq!(second.state(), ReserveState::Released);
        assert_eq!(ledger.held(), q.gross);
        assert_eq!(
            ledger.release_without_creation(&mut second),
            Err(ReserveError::WrongState)
        );
        assert_eq!(
            ledger.begin_creation(&mut first, q.gross - 1),
            Err(ReserveError::NotCovered)
        );
        assert_eq!(first.state(), ReserveState::Held);
        assert_eq!(ledger.begin_creation(&mut first, q.gross), Ok(q));
        assert_eq!(ledger.held(), 0);
        assert_eq!(
            ledger.begin_creation(&mut first, q.gross),
            Err(ReserveError::WrongState)
        );
        ledger.creation_succeeded(&mut first).unwrap();
        assert_eq!(first.state(), ReserveState::Activated);
        assert_eq!(
            ledger.creation_succeeded(&mut first),
            Err(ReserveError::WrongState)
        );
    }

    #[test]
    fn failure_uses_actual_return_and_never_activates_or_double_spends() {
        let q = quote();
        let mut ledger = ProviderReserveLedger::default();
        let mut first = ledger
            .reserve_admission(q, ROOT_PROPOSAL_FEE_TRANCHE)
            .unwrap();
        let mut other = ledger
            .reserve_admission(q, 2 * ROOT_PROPOSAL_FEE_TRANCHE)
            .unwrap();
        ledger.begin_creation(&mut first, 2 * q.gross).unwrap();
        assert_eq!(ledger.held(), q.gross);
        let returned = q.gross - INIT_FEE;
        ledger
            .creation_failed(&mut first, returned, q.gross + returned)
            .unwrap();
        assert_eq!(
            first.state(),
            ReserveState::AwaitingFunding { held: returned }
        );
        assert_eq!(ledger.held(), q.gross + returned);
        assert_eq!(
            ledger.creation_failed(&mut first, returned, q.gross + returned),
            Err(ReserveError::WrongState)
        );
        assert_eq!(
            ledger.creation_succeeded(&mut first),
            Err(ReserveError::WrongState)
        );
        assert_eq!(
            ledger.begin_creation(&mut first, 2 * q.gross),
            Err(ReserveError::WrongState)
        );
        assert_eq!(
            ledger.replenish(&mut first, 2 * q.gross - 1),
            Err(ReserveError::NotCovered)
        );
        ledger.replenish(&mut first, 2 * q.gross).unwrap();
        assert_eq!(ledger.held(), 2 * q.gross);
        ledger.release_without_creation(&mut other).unwrap();
        ledger.begin_creation(&mut first, q.gross).unwrap();
        ledger.creation_succeeded(&mut first).unwrap();
        assert_eq!(ledger.held(), 0);
    }

    #[test]
    fn arbitrary_quote_and_fee_shortfall_do_not_create_a_hold() {
        let q = quote();
        let mut ledger = ProviderReserveLedger::default();
        assert_eq!(
            ledger.reserve_admission(q, q.gross - 1),
            Err(ReserveError::NotCovered)
        );
        assert_eq!(ledger.held(), 0);
        let too_large =
            first_admission_funding(1, 1, 1, ROOT_PROPOSAL_FEE_TRANCHE, true, true).unwrap();
        assert_eq!(
            ledger.reserve_admission(too_large, u128::MAX),
            Err(ReserveError::InvalidQuote)
        );
        assert_eq!(
            ledger.reserve_admission(ProviderDeploymentFunding { gross: 1, ..q }, u128::MAX),
            Err(ReserveError::InvalidQuote)
        );
        assert_eq!(ledger.held(), 0);
    }
}

/// Dedicated native receiver classes for the fresh Root governance calls.
/// Measured legal physical journal + aggregate-state maxima: proposal,
/// population, decision. Commercial 1000 SHELL fee remains unchanged.
pub const PROPOSE_RECEIVER_FUEL: u128 = 12 * FEE_UNIT;
pub const POPULATION_RECEIVER_FUEL: u128 = 6 * FEE_UNIT;
pub const DECISION_RECEIVER_FUEL: u128 = 36 * FEE_UNIT;
pub const PROPOSE_ROUTE: u128 = PROPOSE_RECEIVER_FUEL + crate::DELIVERY_FEE;
pub const PROPOSE_ATTACHMENT: u128 =
    crate::PROPOSAL_CREATION_ATTACHMENT + PROPOSE_ROUTE + crate::CALLBACK_FEE;
pub const FINALIZE_FUNDING: u128 = crate::VOTE_FINALIZE_FUNDING
    + (POPULATION_RECEIVER_FUEL - crate::MINING_FUEL)
    + (DECISION_RECEIVER_FUEL - crate::MINING_FUEL);

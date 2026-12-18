//! The trusted buyer's InferencePolicy enforcement (GOSH Sandbox §5 "Optional native inference
//! policy and wallet"; Interfaces §2 InferencePolicy): offer and request limits before an
//! order or a dispatch, and the cap on its cumulative authorized commercial purchases.

use sandbox_records::InferencePolicy;
use tee_market_api::{economics, Prices};

/// An offer the buyer may order: its exact model and canonical provider URL are in the policy's
/// allowlists, none of its native rates `[input, cached, output]` exceeds the policy's maximum,
/// and it is a protected offer if the policy requires secure inference.
pub fn offer_allowed(
    policy: &InferencePolicy,
    model: &str,
    provider: &str,
    prices: [u64; 3],
    protected: bool,
) -> bool {
    policy.models.iter().any(|m| m == model)
        && policy.providers.iter().any(|p| p == provider)
        && prices[0] <= policy.max_input_price
        && prices[1] <= policy.max_cached_price
        && prices[2] <= policy.max_output_price
        && (protected || !policy.secure_required)
}

/// The token limit and the reserve of a request the buyer may dispatch (GOSH Sandbox §5:
/// `max_tokens_per_request` is the maximum output-token count and the default when the request
/// supplies none; enforce the selected offer's context limit and reserve the full possible
/// input/output cost). The limit `m` is positive, within the policy and within the deal's
/// `context_length` (`TEE_Market.md` 4.4: else `413`), and the buyer sends it as the request's
/// `max_tokens`; the reserve is G3 with `L = context_length` and `max_tokens = m`. `None` refuses.
pub fn request_reserve(
    policy: &InferencePolicy,
    prices: &Prices,
    context_length: u32,
    max_tokens: Option<u64>,
) -> Option<(u32, u128)> {
    let m = max_tokens.unwrap_or(policy.max_tokens_per_request);
    if m == 0 || m > policy.max_tokens_per_request {
        return None;
    }
    let m = u32::try_from(m).ok()?;
    Some((m, economics::reserve(prices, context_length, Some(m))?))
}

/// Why a new debit is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The purchases already authorized plus the debit exceed `max_total_spend`.
    TotalSpend,
    /// The actual wallet balance does not cover the debit.
    Funds,
}

/// GOSH Sandbox §5: a new commercial purchase `amount` (an order or a `next`, its principal and
/// applicable fixed tariffs once) is authorized only if the purchases already `authorized` plus
/// it are within `max_total_spend` and the actual finalized wallet balance `usable` covers it.
pub fn admit(
    max_total_spend: u128,
    authorized: u128,
    amount: u128,
    usable: u128,
) -> Result<(), Refusal> {
    match authorized.checked_add(amount) {
        Some(total) if total <= max_total_spend => {}
        _ => return Err(Refusal::TotalSpend),
    }
    if amount > usable {
        return Err(Refusal::Funds);
    }
    Ok(())
}

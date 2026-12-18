//! The trusted buyer's InferencePolicy enforcement (GOSH Sandbox §5 "Optional native inference
//! policy and wallet"; Interfaces §2 InferencePolicy).

use sandbox_records::InferencePolicy;
use sandbox_supervisor::inference::{admit, offer_allowed, request_reserve, Refusal};
use tee_market_api::Prices;

const MODEL: &str = "llama-3.1-8b-instant";
const PROVIDER: &str = "https://api.groq.com/openai/v1";

fn policy() -> InferencePolicy {
    InferencePolicy {
        models: vec![MODEL.into()],
        providers: vec![PROVIDER.into()],
        max_input_price: 50,
        max_cached_price: 25,
        max_output_price: 80,
        max_total_spend: 1_000,
        max_tokens_per_request: 4096,
        secure_required: false,
        receipt_required: false,
    }
}

#[test]
fn an_offer_is_allowed_only_for_a_listed_model_and_provider_within_every_rate() {
    let p = policy();
    assert!(offer_allowed(&p, MODEL, PROVIDER, [50, 25, 80], false));
    assert!(offer_allowed(&p, MODEL, PROVIDER, [0, 0, 0], false));
    // No implicit wildcard and no prefix or case match.
    let listed = |model, provider| offer_allowed(&p, model, provider, [1, 1, 1], false);
    assert!(!listed("llama-3.1-8b", PROVIDER));
    assert!(!listed("LLAMA-3.1-8B-INSTANT", PROVIDER));
    assert!(!listed(MODEL, "https://api.groq.com/openai"));
    assert!(!listed(MODEL, "https://other.example/v1"));
    // Each rate is bounded by its own maximum.
    assert!(!offer_allowed(&p, MODEL, PROVIDER, [51, 25, 80], false));
    assert!(!offer_allowed(&p, MODEL, PROVIDER, [50, 26, 80], false));
    assert!(!offer_allowed(&p, MODEL, PROVIDER, [50, 25, 81], false));
}

#[test]
fn a_secure_policy_allows_only_a_protected_offer() {
    let mut p = policy();
    assert!(offer_allowed(&p, MODEL, PROVIDER, [1, 1, 1], true));
    p.secure_required = true;
    assert!(!offer_allowed(&p, MODEL, PROVIDER, [1, 1, 1], false));
    assert!(offer_allowed(&p, MODEL, PROVIDER, [1, 1, 1], true));
}

const PRICES: Prices = Prices {
    input: 1_000_000,
    cached: 250_000,
    output: 4_000_000,
};

#[test]
fn a_request_without_max_tokens_takes_the_policy_limit() {
    let p = policy();
    // G3 with L = 8192 and m = 4096: (8192 x 1 + 4096 x 3) SHELL.
    let full = (4096, 8_192 + 4_096 * 3);
    assert_eq!(request_reserve(&p, &PRICES, 8_192, None), Some(full));
    assert_eq!(request_reserve(&p, &PRICES, 8_192, Some(4096)), Some(full));
    assert_eq!(
        request_reserve(&p, &PRICES, 8_192, Some(1)),
        Some((1, 8_192 + 3))
    );
}

#[test]
fn a_request_beyond_the_policy_or_the_context_is_refused() {
    let p = policy();
    assert_eq!(request_reserve(&p, &PRICES, 8_192, Some(4097)), None);
    assert_eq!(request_reserve(&p, &PRICES, 8_192, Some(0)), None);
    // The selected offer's context limit bounds the default as well as an explicit limit.
    assert_eq!(request_reserve(&p, &PRICES, 4_095, None), None);
    assert_eq!(request_reserve(&p, &PRICES, 4_095, Some(4_096)), None);
    assert!(request_reserve(&p, &PRICES, 4_096, None).is_some());
}

#[test]
fn a_debit_is_added_only_within_the_total_spend_and_the_usable_funds() {
    let max = policy().max_total_spend;
    // The policy total counts the current exposure.
    assert_eq!(admit(max, 600, 401, 10_000), Err(Refusal::TotalSpend));
    // The observed usable funds must cover the new debit.
    assert_eq!(admit(max, 600, 400, 399), Err(Refusal::Funds));
    assert_eq!(admit(max, 600, 400, 400), Ok(()));
    assert_eq!(admit(max, 1_000, 1, u128::MAX), Err(Refusal::TotalSpend));
    assert_eq!(
        admit(max, u128::MAX, 1, u128::MAX),
        Err(Refusal::TotalSpend)
    );
}

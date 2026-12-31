//! The trusted buyer's InferencePolicy enforcement (GOSH Sandbox §5 "Optional native inference
//! policy and wallet"; Interfaces §2 InferencePolicy).

use sandbox_records::InferencePolicy;
use sandbox_supervisor::inference::{admit, offer_allowed, request_reserve, Refusal};
use tee_market_api::Rates;
use tee_miner_provider_api::prices::PriceList as _;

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

/// M P2: the one row of `[input, cached, output]` up to `length`, both write prices equal to the
/// input price.
fn one_row([input, cached, output]: [u64; 3], length: u32) -> Rates {
    Rates::chat([0; 32], &[(length, [input, cached, input, input, output])])
}

#[test]
fn an_offer_is_allowed_only_for_a_listed_model_and_provider_within_every_rate() {
    let p = policy();
    let at = |prices| offer_allowed(&p, MODEL, PROVIDER, &one_row(prices, 100), false);
    assert!(at([50, 25, 80]));
    assert!(at([0, 0, 0]));
    // No implicit wildcard and no prefix or case match.
    let one = one_row([1, 1, 1], 100);
    let listed = |model, provider| offer_allowed(&p, model, provider, &one, false);
    assert!(!listed("llama-3.1-8b", PROVIDER));
    assert!(!listed("LLAMA-3.1-8B-INSTANT", PROVIDER));
    assert!(!listed(MODEL, "https://api.groq.com/openai"));
    assert!(!listed(MODEL, "https://other.example/v1"));
    // Each rate is bounded by its own maximum.
    assert!(!at([51, 25, 80]));
    assert!(!at([50, 26, 80]));
    assert!(!at([50, 25, 81]));
}

/// Interfaces §2: the maxima bound every row: `max_input_price` the input price and both write
/// prices, `max_cached_price` the cached and `max_output_price` the output price.
#[test]
fn every_price_of_every_row_is_within_its_maximum() {
    let p = policy();
    let most = [50, 25, 50, 50, 80];
    for last in 1..=3 {
        for row in 0..last {
            for above in 0..=5 {
                let rows = (0..last).map(|at| {
                    let mut price = most;
                    if (at, true) == (row, above < 5) {
                        price[above] += 1;
                    }
                    (100 * (at + 1), price)
                });
                let rates = Rates::chat([0; 32], &rows.collect::<Vec<_>>());
                let allowed = offer_allowed(&p, MODEL, PROVIDER, &rates, false);
                assert_eq!(allowed, above == 5, "{rates:?}");
            }
        }
    }
}

#[test]
fn a_secure_policy_allows_only_a_protected_offer() {
    let mut p = policy();
    let rates = one_row([1, 1, 1], 100);
    assert!(offer_allowed(&p, MODEL, PROVIDER, &rates, true));
    p.secure_required = true;
    assert!(!offer_allowed(&p, MODEL, PROVIDER, &rates, false));
    assert!(offer_allowed(&p, MODEL, PROVIDER, &rates, true));
}

fn rates(length: u32) -> Rates {
    one_row([1_000_000, 250_000, 4_000_000], length)
}

#[test]
fn a_request_without_max_tokens_takes_the_policy_limit() {
    let p = policy();
    // G3 with L = 8192 and m = 4096: (8192 x 1 + 4096 x 3) SHELL.
    let full = (4096, 8_192 + 4_096 * 3);
    assert_eq!(request_reserve(&p, &rates(8_192), None), Some(full));
    assert_eq!(request_reserve(&p, &rates(8_192), Some(4096)), Some(full));
    assert_eq!(
        request_reserve(&p, &rates(8_192), Some(1)),
        Some((1, 8_192 + 3))
    );
}

#[test]
fn a_request_beyond_the_policy_or_the_context_is_refused() {
    let p = policy();
    assert_eq!(request_reserve(&p, &rates(8_192), Some(4097)), None);
    assert_eq!(request_reserve(&p, &rates(8_192), Some(0)), None);
    // The selected offer's context limit bounds the default as well as an explicit limit.
    assert_eq!(request_reserve(&p, &rates(4_095), None), None);
    assert_eq!(request_reserve(&p, &rates(4_095), Some(4_096)), None);
    assert!(request_reserve(&p, &rates(4_096), None).is_some());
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

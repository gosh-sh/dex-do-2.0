//! Technical section 11.2, rule 7: the input tokens written to the provider's cache, split into those
//! that live for the long cache time of the deal and all others.

use serde_json::{value::RawValue, Value};

/// What makes a written token long: the long cache time of the call and the lifetime that the request
/// names as the plugin sent it.
#[derive(Clone, Copy, Debug, Default)]
pub struct CacheWrites {
    long_s: u32,
    requested: Option<u32>,
}

/// The seconds of a lifetime such as `30m` or `1h`.
fn seconds(lifetime: &str) -> Option<u32> {
    let unit = match lifetime.as_bytes().last()? {
        b's' => 1,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    let number = &lifetime[..lifetime.len() - 1];
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u32>().ok()?.checked_mul(unit)
}

/// The one lifetime that `prompt_cache_options` and every `cache_control` of a request name. None without
/// such a member, with different lifetimes and with a member that names none.
fn requested(sent: &Value) -> Option<u32> {
    fn items(value: &Value) -> impl Iterator<Item = &Value> {
        value.as_array().into_iter().flatten()
    }
    let messages = || items(&sent["messages"]);
    let mut lifetimes = std::iter::once(sent)
        .chain(messages())
        .chain(messages().flat_map(|message| items(&message["content"])))
        .chain(items(&sent["tools"]))
        .filter_map(|value| value.get("cache_control"))
        .chain(sent.get("prompt_cache_options"))
        .filter(|mark| !mark.is_null())
        .map(|mark| mark["ttl"].as_str().and_then(seconds));
    let first = lifetimes.next()??;
    lifetimes.all(|next| next == Some(first)).then_some(first)
}

impl CacheWrites {
    pub fn new(sent: &Value, cache_long_s: u32) -> Self {
        Self {
            long_s: cache_long_s,
            requested: requested(sent),
        }
    }

    /// The tokens written short and long of a `prompt_tokens_details`: `cache_write_tokens`, whose parts
    /// in `cache_write_tokens_details` carry their lifetime in the name (`ttl_30m_tokens`). Both are 0
    /// without a report, and None if the report is not readable or its parts exceed it.
    pub fn split(&self, details: Option<&RawValue>) -> (Option<u64>, Option<u64>) {
        let details = details
            .and_then(|details| serde_json::from_str::<Value>(details.get()).ok())
            .unwrap_or_default();
        self.parts(&details)
            .map_or((None, None), |(short, long)| (Some(short), Some(long)))
    }

    fn parts(&self, details: &Value) -> Option<(u64, u64)> {
        let named: Vec<(u32, &Value)> = details["cache_write_tokens_details"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, tokens)| {
                let lifetime = name.strip_prefix("ttl_")?.strip_suffix("_tokens")?;
                Some((seconds(lifetime)?, tokens))
            })
            .collect();
        let is_long = |lifetime| self.long_s != 0 && lifetime == self.long_s;
        let (mut sum, mut long) = (0u64, 0u64);
        for (lifetime, tokens) in &named {
            let tokens = tokens.as_u64()?;
            sum = sum.checked_add(tokens)?;
            if is_long(*lifetime) {
                long += tokens;
            }
        }
        let written = match details.get("cache_write_tokens") {
            Some(written) => written.as_u64()?,
            None => sum,
        };
        // The request names the lifetime only where the response names none.
        if named.is_empty() && self.requested.is_some_and(is_long) {
            long = written;
        }
        (sum <= written).then(|| (written - long, long))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn split(sent: Value, long_s: u32, details: &str) -> (Option<u64>, Option<u64>) {
        let details = RawValue::from_string(details.to_owned()).unwrap();
        CacheWrites::new(&sent, long_s).split(Some(&details))
    }

    #[test]
    fn a_response_that_names_the_lifetimes_decides_alone() {
        let named = r#"{"cached_tokens":4000,"cache_write_tokens":7000,
            "cache_write_tokens_details":{"ttl_30m_tokens":3000,"ttl_12h_tokens":4000}}"#;
        let hour = || json!({"cache_control":{"type":"ephemeral","ttl":"1h"}});
        assert_eq!(split(json!({}), 43_200, named), (Some(3_000), Some(4_000)));
        assert_eq!(split(json!({}), 1_800, named), (Some(4_000), Some(3_000)));
        // Neither lifetime is the long one of the deal, whatever the request says.
        assert_eq!(split(hour(), 3_600, named), (Some(7_000), Some(0)));
        assert_eq!(split(json!({}), 0, named), (Some(7_000), Some(0)));
        // Tokens that the response leaves without a name are short.
        let rest =
            r#"{"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_1h_tokens":10}}"#;
        assert_eq!(split(hour(), 3_600, rest), (Some(6_990), Some(10)));
        let parts = r#"{"cache_write_tokens_details":{"ttl_5m_tokens":2,"ttl_60m_tokens":3}}"#;
        assert_eq!(split(json!({}), 3_600, parts), (Some(2), Some(3)));
    }

    #[test]
    fn else_the_one_lifetime_of_the_request_decides() {
        let written = r#"{"cache_write_tokens":90,"cache_write_tokens_details":null}"#;
        let mark = |ttl: &str| json!({"type":"ephemeral","ttl":ttl});
        let bare = json!({"type":"ephemeral"});
        let (short, long) = ((Some(90), Some(0)), (Some(0), Some(90)));
        for (sent, expected) in [
            (json!({}), short),
            (json!({"cache_control":mark("1h")}), long),
            (json!({"cache_control":mark("5m")}), short),
            (json!({"cache_control":bare}), short),
            (json!({"cache_control":mark("soon")}), short),
            (json!({"tools":[{"cache_control":mark("1h")}]}), long),
            (
                json!({"messages":[{"role":"user","cache_control":mark("60m")}]}),
                long,
            ),
            (
                json!({"tools":[{"cache_control":mark("1h")}],
                    "messages":[{"content":"x"},{"content":[{"text":"a"},{"cache_control":mark("1h")}]}]}),
                long,
            ),
            (json!({"prompt_cache_options":mark("60m")}), long),
            (json!({"prompt_cache_options":mark("30m")}), short),
            (json!({"prompt_cache_options":null}), short),
            (
                json!({"prompt_cache_options":mark("1h"),"cache_control":mark("1h")}),
                long,
            ),
            (
                json!({"prompt_cache_options":mark("30m"),"cache_control":mark("1h")}),
                short,
            ),
            (
                json!({"prompt_cache_options":{},"cache_control":mark("1h")}),
                short,
            ),
            // Two lifetimes, or a mark that names none: the response does not split them.
            (
                json!({"tools":[{"cache_control":mark("1h")}],
                    "messages":[{"content":[{"cache_control":mark("5m")}]}]}),
                short,
            ),
            (
                json!({"tools":[{"cache_control":mark("1h")}],
                    "messages":[{"content":[{"cache_control":bare}]}]}),
                short,
            ),
        ] {
            assert_eq!(split(sent.clone(), 3_600, written), expected, "{sent}");
            assert_eq!(split(sent, 0, written), short);
        }
    }

    #[test]
    fn no_report_is_zero_and_an_unreadable_one_is_nothing() {
        let hour = || json!({"cache_control":{"ttl":"1h"}});
        assert_eq!(CacheWrites::default().split(None), (Some(0), Some(0)));
        for none in ["{}", "null", "[]", r#"{"cached_tokens":5}"#] {
            assert_eq!(split(hour(), 3_600, none), (Some(0), Some(0)), "{none}");
        }
        for bad in [
            r#"{"cache_write_tokens":-1}"#,
            r#"{"cache_write_tokens":"7"}"#,
            r#"{"cache_write_tokens":7,"cache_write_tokens_details":{"ttl_1h_tokens":1.5}}"#,
            r#"{"cache_write_tokens":7,"cache_write_tokens_details":{"ttl_1h_tokens":8}}"#,
            r#"{"cache_write_tokens":7,"cache_write_tokens_details":{"ttl_1h_tokens":4,"ttl_5m_tokens":4}}"#,
        ] {
            assert_eq!(split(hour(), 3_600, bad), (None, None), "{bad}");
        }
    }
}

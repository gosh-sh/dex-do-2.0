//! Market P2, technical section 9.4: the one complete, deterministic validator
//! of the seller program's `config`. The miner core runs it before it accepts or
//! seals a replacement; the seller program runs it on the accepted bytes and
//! applies that same result. It makes no membership decision: a valid pair
//! without a usable grant, discovery or qualification stays unsold.

use crate::endpoint::{canonical_endpoint, model_id};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt};
use tee_miner_verifier::Collateral;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SellerConfig {
    pub address: String,
    /// P2: the raw collateral (the V10 object), the key of its cache entry
    /// (V4), or both, the cache key then selecting the input of `verify` (V5).
    #[serde(default)]
    pub collateral: Option<Value>,
    #[serde(default)]
    pub cache_key: Option<String>,
    pub models: BTreeMap<String, BTreeMap<String, PairConfig>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairConfig {
    pub prices: [u64; 3],
    /// P2: the owner's requested maximum of simultaneous sale slots of this
    /// pair; 0 means no new sale.
    pub deals: u32,
    /// P2: the optional offered bound; `null` or omitted derives the limit
    /// from the provider's authenticated metadata, otherwise it is positive.
    #[serde(default)]
    pub context_length: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `400 malformed`.
    Malformed,
}

/// Validates `bytes` as a seller `config`: models are exact API model IDs and
/// providers canonical HTTPS endpoints (technical section 4).
pub fn validate(bytes: &[u8]) -> Result<SellerConfig, ConfigError> {
    let value = strict_json(bytes).ok_or(ConfigError::Malformed)?;
    if !value.is_object() {
        return Err(ConfigError::Malformed);
    }
    let config: SellerConfig = serde_json::from_value(value).map_err(|_| ConfigError::Malformed)?;
    // P2: the raw collateral is the V10 object of the verifier core's own
    // type; with a cache key it is only the raw opening of the local handoff,
    // which Nitro, having no cache entry (V10), never has.
    let raw = config
        .collateral
        .as_ref()
        .map(|raw| serde_json::from_value::<Collateral>(raw.clone()).ok());
    let collateral = match (raw, &config.cache_key) {
        (Some(raw), None) => raw.is_some(),
        (None, Some(key)) => lower_hex(key, 32),
        (Some(raw), Some(key)) => {
            lower_hex(key, 32) && matches!(raw, Some(Collateral::Snp(_) | Collateral::Tdx(_)))
        }
        (None, None) => false,
    };
    if !valid_address(&config.address)
        || !collateral
        || config.models.iter().any(|(model, pairs)| {
            !model_id(model)
                || pairs.iter().any(|(provider, pair)| {
                    !canonical_endpoint(provider)
                        || pair.prices[1] > pair.prices[0]
                        || pair.context_length == Some(0)
                })
        })
    {
        return Err(ConfigError::Malformed);
    }
    Ok(config)
}

fn lower_hex(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Market P2: ASCII `<host>:8701` of at most 283 bytes, so that the handover
/// event of S9 fits the AVM limit of 500 bytes (market section 3.1); `<host>`
/// is not empty, has no whitespace, control byte, `/`, `?`, `#` or `@`, and has
/// a `:` only as an IPv6 address in brackets.
pub fn valid_address(address: &str) -> bool {
    if !address.is_ascii()
        || address.len() > 283
        || address
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some(host) = address.strip_suffix(":8701") else {
        return false;
    };
    !host.is_empty()
        && !host.contains(['/', '?', '#', '@'])
        && (!host.contains(':')
            || host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok()))
}

/// JSON with no duplicate object field at any depth.
pub fn strict_json(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<StrictValue>(bytes)
        .map(|v| v.0)
        .ok()
}

struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Unique;
        impl<'de> Visitor<'de> for Unique {
            type Value = StrictValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate fields")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| StrictValue(n.into()))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictValue(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(v) = seq.next_element::<StrictValue>()? {
                    values.push(v.0);
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate field"));
                    }
                    values.insert(key, map.next_value::<StrictValue>()?.0);
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Unique)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(collateral: Option<Value>, cache_key: Option<&str>) -> Result<(), ConfigError> {
        let mut config = json!({"address":"seller.example:8701",
            "models":{"canonical":{"https://api.example.com/v1":{"prices":[2,1,3],"deals":1,"context_length":null}}}});
        if let Some(collateral) = collateral {
            config["collateral"] = collateral;
        }
        if let Some(key) = cache_key {
            config["cache_key"] = json!(key);
        }
        validate(&serde_json::to_vec(&config).unwrap()).map(|_| ())
    }

    fn snp() -> Value {
        json!({"kind":"snp","data":{"ark_der":"AA==","intermediate_der":"AA==","vek_der":"AA==","crls_der":["AA=="]}})
    }

    /// Market P2, V10: the raw collateral is the typed V10 object.
    #[test]
    fn p2_raw_collateral_is_a_typed_v10_object() {
        let key = "41".repeat(32);
        assert_eq!(config(Some(snp()), None), Ok(()));
        assert_eq!(
            config(Some(json!({"kind":"nitro","data":{}})), None),
            Ok(())
        );
        assert_eq!(config(None, Some(&key)), Ok(()));
        for malformed in [
            json!({"kind":"snp","data":{}}),
            json!({"kind":"snp","data":{"ark_der":"AA==","intermediate_der":"AA==","vek_der":"AA==","crls_der":[],"extra":1}}),
            json!({"kind":"snp","data":{"ark_der":"not base64","intermediate_der":"AA==","vek_der":"AA==","crls_der":[]}}),
            json!({"kind":"tdx","data":{}}),
            json!({"kind":"nitro","data":{"x":1}}),
            json!({"kind":"sgx","data":{}}),
            json!({"kind":"snp"}),
        ] {
            assert_eq!(
                config(Some(malformed.clone()), None),
                Err(ConfigError::Malformed),
                "{malformed}"
            );
        }
        assert_eq!(config(None, None), Err(ConfigError::Malformed));
    }

    /// Market P2: raw SNP or TDX collateral may come with a cache key, as
    /// the raw opening of the local handoff; Nitro has no cache entry.
    #[test]
    fn p2_raw_collateral_may_come_with_a_cache_key() {
        let key = "41".repeat(32);
        assert_eq!(config(Some(snp()), Some(&key)), Ok(()));
        assert_eq!(config(Some(snp()), Some("zz")), Err(ConfigError::Malformed));
        assert_eq!(
            config(Some(json!({"kind":"nitro","data":{}})), Some(&key)),
            Err(ConfigError::Malformed)
        );
        assert_eq!(
            config(Some(json!({"kind":"snp","data":{}})), Some(&key)),
            Err(ConfigError::Malformed)
        );
    }

    /// Market P2, T §4: providers are canonical HTTPS endpoints, models exact
    /// API model IDs and the optional offered context bound positive; no
    /// membership decision refuses a syntactically valid pair.
    #[test]
    fn p2_pairs_are_canonical_endpoints_and_model_ids() {
        let pair = |model: &str, provider: &str, context: Value| {
            let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
                "models":{model:{provider:{"prices":[2,1,3],"deals":1,"context_length":context}}}});
            validate(&serde_json::to_vec(&config).unwrap()).map(|_| ())
        };
        let url = "https://api.example.com/v1";
        assert_eq!(pair("openai/gpt-oss-120b", url, json!(null)), Ok(()));
        assert_eq!(pair("m", "https://unknown.example", json!(8192)), Ok(()));
        for (model, provider, context) in [
            ("m", "provider", json!(null)),
            ("m", "https://api.example.com/v1/", json!(null)),
            ("m", "http://api.example.com/v1", json!(null)),
            ("m", "https://127.0.0.1/v1", json!(null)),
            ("", url, json!(null)),
            ("m n", url, json!(null)),
            (&"m".repeat(129), url, json!(null)),
            ("m", url, json!(0)),
            ("m", url, json!(-1)),
            ("m", url, json!(4294967296u64)),
        ] {
            assert_eq!(
                pair(model, provider, context.clone()),
                Err(ConfigError::Malformed),
                "{model} {provider} {context}"
            );
        }
        // P2: the optional bound may be omitted, which is `null`.
        let omitted = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
            "models":{"m":{url:{"prices":[2,1,3],"deals":1}}}});
        let config = validate(&serde_json::to_vec(&omitted).unwrap()).unwrap();
        assert_eq!(config.models["m"][url].context_length, None);
    }
}

/// P8, T section 9.1. Only these words cross the socket into public status.
#[derive(Clone, Copy, Debug, serde::Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SaleBlock {
    Config,
    Report,
    Stale,
    Standing,
    Terms,
    Reconcile,
    Claim,
    Registration,
    Credentials,
    Model,
    Slots,
    Probe,
    Running,
    Failed,
    ProbeAuth,
    ProbeQuota,
    #[serde(rename = "probe_429")]
    Probe429,
    #[serde(rename = "probe_4xx")]
    Probe4xx,
    #[serde(rename = "probe_5xx")]
    Probe5xx,
    Book,
    BookRead,
    Wallet,
    Market,
    Ending,
    Context,
    Protection,
    Withdrawal,
    Sell,
    Demand,
}

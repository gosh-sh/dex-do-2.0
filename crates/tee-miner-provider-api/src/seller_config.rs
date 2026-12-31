//! Market P2, technical section 9.4: the one complete, deterministic validator
//! of the seller program's `config`. The miner core runs it before it accepts or
//! seals a replacement; the seller program runs it on the accepted bytes and
//! applies that same result. It makes no membership decision: a valid pair
//! without a usable grant, discovery or qualification stays unsold.

use crate::prices::{kind, PriceList};
use crate::{
    endpoint::{canonical_endpoint, host_port, market_model, model_id},
    sale::{Sale, Text},
};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt};
use tee_market_api::{RateLine, Rates};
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
    /// K1: the models that are not for sale, because another one has the same market name.
    #[serde(skip)]
    pub same_name: Vec<String>,
}

#[derive(Deserialize)]
#[serde(try_from = "PairFields")]
pub struct PairConfig {
    /// P2: the stated rates; the form `prices` is read into one row.
    pub rates: PairRates,
    /// P2: the owner's requested maximum of simultaneous sale slots of this
    /// pair; 0 means no new sale.
    pub deals: u32,
    /// P2: the optional offered bound; `null` or omitted derives the limit
    /// from the provider's authenticated metadata, otherwise it is positive.
    pub context_length: Option<u32>,
}

/// P2: the `rates` of a pair as the owner states them: the `rows` of a chat model, or for a model
/// of any kind its `lines` with the `text` that says how they are counted.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PairRates {
    /// Both stand beside `rows` only; the `text` states them for `lines`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_short_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_long_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<PairRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<PairLine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<Text>,
    /// The members of a probe's request beside its model and its question.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub probe: Map<String, Value>,
}

/// G3: one price per 1,000,000 units of `kind`, by its name in the market canon.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairLine {
    pub kind: String,
    #[serde(default)]
    pub size: u8,
    #[serde(default)]
    pub variant: u8,
    /// The greatest length of a request at this price; omitted without an end.
    #[serde(default)]
    pub up_to: Option<u32>,
    pub price: u64,
}

/// P2, G3: the largest input of a row, `null` in the last one, which means the
/// offered context length, and its prices `[input, cached, write_short,
/// write_long, output]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairRow {
    #[serde(deserialize_with = "Option::deserialize")]
    pub up_to: Option<u32>,
    pub prices: [u64; 5],
}

/// P2: `prices`, `[input, cached, output]`, is one row whose write prices are the input price,
/// with no stated cache times.
impl From<[u64; 3]> for PairRates {
    fn from([input, cached, output]: [u64; 3]) -> Self {
        Self {
            rows: vec![PairRow {
                up_to: None,
                prices: [input, cached, input, input, output],
            }],
            cache_short_s: Some(0),
            cache_long_s: Some(0),
            ..Self::default()
        }
    }
}

impl PairRates {
    /// G3: the form that no offered context length can change.
    fn valid(&self) -> bool {
        if !self.lines.is_empty() {
            return self.rows.is_empty()
                && self.cache_short_s.or(self.cache_long_s).is_none()
                && self.sale(u32::MAX, None).is_some();
        }
        let cached = self.cache_short_s.is_some() && self.cache_long_s.is_some();
        if !cached || self.text.is_some() || !self.probe.is_empty() {
            return false;
        }
        let Some((last, limited)) = self.rows.split_last() else {
            return false;
        };
        last.up_to.is_none()
            && limited.iter().all(|row| row.up_to > Some(0))
            && limited.windows(2).all(|rows| rows[0].up_to < rows[1].up_to)
            && self.rows.iter().all(|row| row.prices[1] <= row.prices[0])
    }

    /// The pricing method, by which the model has its Book.
    pub fn method(&self) -> u64 {
        let sale = self.sale(u32::MAX, None);
        sale.and_then(|sale| sale.rates.method()).unwrap_or(0)
    }

    /// Whether the provider's context length ends the list.
    pub fn is_tokens(&self) -> bool {
        self.method() == 0
    }

    /// P2, G3: the list and the text that the pair offers at the context `length`, the end of
    /// the last price of its tokens; none if another price reaches it. `operation` is the path that
    /// the provider answered.
    pub fn sale(&self, length: u32, operation: Option<&str>) -> Option<Sale> {
        let op = || vec![operation.unwrap_or("/chat/completions").to_owned()];
        if self.lines.is_empty() {
            let rows: Vec<_> = self
                .rows
                .iter()
                .map(|row| (row.up_to.unwrap_or(length), row.prices))
                .collect();
            let text = Text {
                op: op(),
                cache_s: self
                    .cache_short_s
                    .zip(self.cache_long_s)
                    .map(<[u32; 2]>::from),
                ..Text::default()
            };
            return Sale::new(Rates::chat([0; 32], &rows), text);
        }
        let line = |line: &PairLine| {
            let kind = kind::NAMES.iter().position(|name| *name == line.kind)?;
            Some(RateLine {
                kind: u8::try_from(kind).ok()?,
                size: line.size,
                variant: line.variant,
                up_to: line.up_to.unwrap_or(u32::MAX),
                price: line.price,
            })
        };
        let mut rates = Rates {
            text_sha256: [0; 32],
            lines: self.lines.iter().map(line).collect::<Option<_>>()?,
        };
        if rates.method() == Some(0) {
            for (line, stated) in rates.lines.iter_mut().zip(&self.lines) {
                if line.key().is_token() && stated.up_to.is_none() {
                    line.up_to = length;
                }
            }
        }
        let mut text = self.text.clone().unwrap_or_default();
        if text.op.is_empty() {
            text.op = op();
        }
        Sale::new(rates, text)
    }
}

/// P2: a pair as written: `prices` or, in their place, `rates`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename = "PairConfig")]
struct PairFields {
    #[serde(default, deserialize_with = "stated")]
    prices: Option<[u64; 3]>,
    #[serde(default, deserialize_with = "stated")]
    rates: Option<PairRates>,
    deals: u32,
    #[serde(default)]
    context_length: Option<u32>,
}

/// A member that may be omitted but is never `null`.
fn stated<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl TryFrom<PairFields> for PairConfig {
    type Error = &'static str;
    fn try_from(pair: PairFields) -> Result<Self, Self::Error> {
        let rates = match (pair.prices, pair.rates) {
            (Some(prices), None) => prices.into(),
            (None, Some(rates)) => rates,
            _ => return Err("a pair has either `prices` or `rates`"),
        };
        Ok(Self {
            rates,
            deals: pair.deals,
            context_length: pair.context_length,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `400 malformed`.
    Malformed,
}

/// Validates `bytes` as a seller `config`: models are API model IDs, kept by their
/// market names, and providers canonical HTTPS endpoints (technical section 4).
pub fn validate(bytes: &[u8]) -> Result<SellerConfig, ConfigError> {
    let value = strict_json(bytes).ok_or(ConfigError::Malformed)?;
    if !value.is_object() {
        return Err(ConfigError::Malformed);
    }
    let mut config: SellerConfig =
        serde_json::from_value(value).map_err(|_| ConfigError::Malformed)?;
    // K1: two models with one market name would be sold in one Book, so neither is.
    let mut named: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for (model, pairs) in std::mem::take(&mut config.models) {
        let name = market_model(&model).to_owned();
        named.entry(name).or_default().push((model, pairs));
    }
    for (name, mut models) in named {
        if models.len() == 1 {
            config
                .models
                .extend(models.pop().map(|(_, pairs)| (name, pairs)));
        } else {
            config
                .same_name
                .extend(models.into_iter().map(|(model, _)| model));
        }
    }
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
            let mut methods = pairs.values().map(|pair| pair.rates.method());
            let first = methods.next();
            !model_id(model)
                // P7: a seller sells a model in one Book.
                || methods.any(|method| Some(method) != first)
                || pairs.iter().any(|(provider, pair)| {
                    !canonical_endpoint(provider)
                        || !pair.rates.valid()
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

/// Market P2: ASCII `<host>:<port>` of at most 283 bytes, so that the handover
/// event of S9 fits the AVM limit of 500 bytes (market section 3.1); `<host>`
/// is an IPv6 address in brackets, or it is not empty and has no whitespace,
/// control byte, `/`, `?`, `#`, `@` or `:`.
pub fn valid_address(address: &str) -> bool {
    if !address.is_ascii()
        || address.len() > 283
        || address
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some((host, _)) = host_port(address) else {
        return false;
    };
    let ipv6 = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    ipv6.map_or(
        !host.is_empty() && !host.contains(['/', '?', '#', '@', ':']),
        |ipv6| ipv6.parse::<std::net::Ipv6Addr>().is_ok(),
    )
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
        let mut config = json!({"address":"seller.example:23456",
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
        // K1: a longer name is kept as the market knows it; two with one market name are not sold, the others are.
        let config = |models: &[String]| {
            let pair = json!({url:{"prices":[2,1,3],"deals":1}});
            let models: BTreeMap<_, _> = models.iter().map(|model| (model, &pair)).collect();
            let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":models});
            validate(&serde_json::to_vec(&config).unwrap()).map(|config| {
                (
                    config.models.into_keys().collect::<Vec<_>>(),
                    config.same_name,
                )
            })
        };
        let long = "m".repeat(129);
        assert_eq!(
            config(std::slice::from_ref(&long)),
            Ok((vec!["m".repeat(128)], vec![]))
        );
        let same = vec![long, "m".repeat(130)];
        let all = [&same[..], &["other".to_owned()]].concat();
        assert_eq!(config(&all), Ok((vec!["other".to_owned()], same)));
        for (model, provider, context) in [
            ("m", "provider", json!(null)),
            ("m", "https://api.example.com/v1/", json!(null)),
            ("m", "http://api.example.com/v1", json!(null)),
            ("m", "https://127.0.0.1/v1", json!(null)),
            ("", url, json!(null)),
            ("m n", url, json!(null)),
            (&format!(" {}", "m".repeat(129)), url, json!(null)),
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
    #[serde(rename = "another machine is registered for this wallet")]
    Replaced,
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
    /// The provider says that the account or the key has no money left.
    Account,
    /// The provider's answer had no token counts.
    ProbeUsage,
    /// The provider's answer named no model or another one.
    ProbeModel,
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

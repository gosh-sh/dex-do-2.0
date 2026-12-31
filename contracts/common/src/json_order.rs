//! Input-key validation shared by the serde-based contract message readers.
//! Included by those readers, whose existing dependencies supply serde/JSON.

use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::fmt;

pub fn validate(bytes: &[u8]) -> Result<(), serde_json::Error> {
    serde_json::from_slice::<Ordered>(bytes).map(|_| ())
}

struct Ordered;

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(OrderedVisitor)
    }
}

struct OrderedVisitor;

impl<'de> Visitor<'de> for OrderedVisitor {
    type Value = Ordered;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("JSON with strictly increasing object field names")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Ordered, E> {
        Ok(Ordered)
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Ordered, E> {
        Ok(Ordered)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Ordered, E> {
        Ok(Ordered)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Ordered, E> {
        Ok(Ordered)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Ordered, E> {
        Ok(Ordered)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Ordered, E> {
        Ok(Ordered)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Ordered, A::Error> {
        while values.next_element::<Ordered>()?.is_some() {}
        Ok(Ordered)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Ordered, A::Error> {
        let mut previous: Option<String> = None;
        while let Some(name) = fields.next_key::<String>()? {
            if previous
                .as_deref()
                .is_some_and(|last| last >= name.as_str())
            {
                return Err(de::Error::custom("duplicate or out-of-order JSON field"));
            }
            previous = Some(name);
            fields.next_value::<Ordered>()?;
        }
        Ok(Ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn original_order_is_checked_before_map_decoding_can_sort_it() {
        for raw in [
            r#"{"b":1,"a":2}"#,
            r#"{"a":{"b":1,"a":2}}"#,
            r#"{"a":[{"b":1,"a":2}]}"#,
            r#"{"a":1,"a":2}"#,
        ] {
            assert!(validate(raw.as_bytes()).is_err(), "{raw}");
        }
        for raw in [
            r#"{"a":[{"a":1,"b":2}],"b":null}"#,
            "{}",
            r#"{"amount":340282366920938463463374607431768211455}"#,
        ] {
            assert!(validate(raw.as_bytes()).is_ok(), "{raw}");
        }
    }
}

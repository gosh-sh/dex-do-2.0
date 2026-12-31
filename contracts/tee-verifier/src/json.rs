//! JSON syntax checks shared by build-policy admission and message decoding.

use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{value::RawValue, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

#[path = "../../common/src/json_order.rs"]
mod json_order;

/// Message readers validate the original names before a map can sort them.
#[allow(dead_code)] // The build script shares this module but only reads policy files.
pub fn parse_ordered(bytes: &[u8]) -> Result<Value, ()> {
    json_order::validate(bytes).map_err(|_| ())?;
    let raw: &RawValue = serde_json::from_slice(bytes).map_err(|_| ())?;
    raw_value(raw)
}

/// Check the original stream before `Value` can discard duplicate names.
#[allow(dead_code)] // Policy-only reader in the build script sharing this module.
pub fn parse(bytes: &[u8]) -> Result<Value, ()> {
    serde_json::from_slice::<UniqueJson>(bytes).map_err(|_| ())?;
    let raw: &RawValue = serde_json::from_slice(bytes).map_err(|_| ())?;
    raw_value(raw)
}

fn raw_value(raw: &RawValue) -> Result<Value, ()> {
    // Preserve literal objects even when their keys resemble serde_json's
    // arbitrary-precision Number transport. Such an object is never a JSON
    // integer and must not be coerced into one by Value's private-key visitor.
    match raw.get().trim_start().as_bytes().first() {
        Some(b'{') => {
            let fields: BTreeMap<String, &RawValue> =
                serde_json::from_str(raw.get()).map_err(|_| ())?;
            fields
                .into_iter()
                .map(|(key, value)| Ok((key, raw_value(value)?)))
                .collect::<Result<serde_json::Map<_, _>, ()>>()
                .map(Value::Object)
        }
        Some(b'[') => {
            let entries: Vec<&RawValue> = serde_json::from_str(raw.get()).map_err(|_| ())?;
            entries
                .into_iter()
                .map(raw_value)
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        _ => serde_json::from_str(raw.get()).map_err(|_| ()),
    }
}

#[allow(dead_code)] // Policy-only visitor; message readers use json_order.
struct UniqueJson;

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[allow(dead_code)] // Policy-only visitor; message readers use json_order.
struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = UniqueJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON without duplicate object keys")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(UniqueJson)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        while values.next_element::<UniqueJson>()?.is_some() {}
        Ok(UniqueJson)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self::Value, A::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = fields.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom("duplicate object key"));
            }
            fields.next_value::<UniqueJson>()?;
        }
        Ok(UniqueJson)
    }
}

/// Serde structs also accept positional arrays. Compare against their encoded
/// shape to require objects throughout a fully typed, trusted build artifact.
#[allow(dead_code)] // Used by the build script, whose source shares this module.
pub fn object_shapes(input: &Value, typed: &Value) -> bool {
    match typed {
        Value::Object(fields) => input.as_object().is_some_and(|object| {
            fields.iter().all(|(name, expected)| {
                object
                    .get(name)
                    .is_some_and(|actual| object_shapes(actual, expected))
            })
        }),
        Value::Array(entries) => input.as_array().is_some_and(|actual| {
            actual.len() == entries.len()
                && actual
                    .iter()
                    .zip(entries)
                    .all(|(actual, expected)| object_shapes(actual, expected))
        }),
        _ => true,
    }
}

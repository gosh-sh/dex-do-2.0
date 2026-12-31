//! Whole chat responses (technical sections 11.2 and 17). Keep only the
//! fields the receipt, progress and tool-call checks read. Still deserialize
//! every other token with the normal JSON number, string and depth checks.

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{value::RawValue, Map, Value};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Root,
    Error,
    Choices,
    Choice,
    Message,
    Calls,
    Call,
    Function,
    Text,
    Code,
    Arguments,
    Skip,
}

impl Field {
    fn member(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "id" | "model")
            | (Self::Error, "message")
            | (Self::Function, "arguments" | "name") => Self::Text,
            (Self::Root, "error") => Self::Error,
            (Self::Error, "code") => Self::Code,
            (Self::Root, "choices") => Self::Choices,
            (Self::Choice, "message") => Self::Message,
            (Self::Message, "tool_calls") => Self::Calls,
            (Self::Call, "function") => Self::Function,
            _ => Self::Skip,
        }
    }

    fn read(self, bytes: &[u8]) -> serde_json::Result<Value> {
        let mut input = serde_json::Deserializer::from_slice(bytes);
        let value = self.deserialize(&mut input)?;
        input.end()?;
        Ok(value)
    }
}

impl<'de> DeserializeSeed<'de> for Field {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Field {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(if self == Self::Code {
            n.into()
        } else {
            Value::Null
        })
    }
    fn visit_i64<E>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_str<E>(self, text: &str) -> Result<Value, E> {
        Ok(if self == Self::Text {
            text.into()
        } else {
            Value::Null
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        let mut first = true;
        while let Some(key) = map.next_key::<String>()? {
            // Match serde_json::Value's first-member interpretation.
            if first && key == "$serde_json::private::RawValue" {
                let text = map.next_value::<String>()?;
                return self.read(text.as_bytes()).map_err(A::Error::custom);
            }
            first = false;
            let field = self.member(&key);
            let value = map.next_value_seed(field)?;
            if field != Self::Skip
                || self == Self::Root && matches!(key.as_str(), "usage" | "x_groq")
            {
                object.insert(key, value);
            }
        }
        Ok(if self == Self::Skip {
            Value::Null
        } else {
            Value::Object(object)
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let element = match self {
            Self::Choices => Self::Choice,
            Self::Calls => Self::Call,
            _ => Self::Skip,
        };
        // Reduce each array as it arrives. Map insertion above keeps the
        // last occurrence of a repeated choices, message or tool_calls key.
        let mut malformed = false;
        while let Some(item) = seq.next_element_seed(element)? {
            malformed |= match element {
                Self::Choice => item["message"]["tool_calls"].as_bool().unwrap_or_default(),
                Self::Call => {
                    let function = &item["function"];
                    function["name"].as_str().is_none_or(str::is_empty)
                        || !function["arguments"].as_str().is_some_and(|text| {
                            Self::Arguments
                                .read(text.as_bytes())
                                .is_ok_and(|v| v.is_object())
                        })
                }
                _ => false,
            };
        }
        Ok(if element == Self::Skip {
            Value::Null
        } else {
            Value::Bool(malformed)
        })
    }
}

/// Read one field separately when the adapter skips oversized metadata.
pub fn member(name: &str, bytes: &[u8]) -> serde_json::Result<Value> {
    Field::Root.member(name).read(bytes)
}

/// The receipt fields of a whole chat answer. The choices member holds
/// whether any tool call was malformed. Usage is read from the original bytes.
pub fn chat_object(bytes: &[u8]) -> serde_json::Result<Option<Map<String, Value>>> {
    Ok(match Field::Root.read(bytes)? {
        Value::Object(object) => Some(object),
        _ => None,
    })
}

/// Borrow just the raw metadata. Keep last-key-wins even when a provider
/// repeats a member. Large unrelated top-level maps must not become trees.
pub fn metadata(bytes: &[u8]) -> BTreeMap<String, &RawValue> {
    struct Metadata;
    impl<'de> Visitor<'de> for Metadata {
        type Value = BTreeMap<String, &'de RawValue>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("chat response metadata")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut fields = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                let raw = map.next_value::<&RawValue>()?;
                if matches!(
                    key.as_str(),
                    "id" | "model" | "usage" | "x_groq" | "error" | "choices"
                ) {
                    fields.insert(key, raw);
                }
            }
            Ok(fields)
        }
    }
    let mut input = serde_json::Deserializer::from_slice(bytes);
    input
        .deserialize_map(Metadata)
        .and_then(|fields| {
            input.end()?;
            Ok(fields)
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn discarded_tokens_are_checked_and_duplicate_fields_keep_the_last_value() {
        let wire = br#"{"id":"a","id":"b","choices":[{"message":{"tool_calls":[null]},"message":{"content":"text"},"logprobs":[[{},{}]]}],"usage":{ "x": 1 }}"#;
        let object = chat_object(wire).unwrap().unwrap();
        assert_eq!(object["id"], "b");
        assert_eq!(object["choices"], false);
        assert_eq!(metadata(wire)["usage"].get(), r#"{ "x": 1 }"#);
        assert!(chat_object(br#"{"ignored":"\ud800"}"#).is_err());
        // The normal check of a number: a crate that enables arbitrary_precision for the whole
        // build, as the verifier contract in the tests of the workspace, turns it off.
        let number = br#"{"ignored":1e999}"#;
        let normal = serde_json::from_slice::<Value>(number).is_err();
        assert_eq!(chat_object(number).is_err(), normal);
    }

    #[test]
    fn one_malformed_call_in_any_choice_marks_the_whole_answer() {
        for (argument, malformed) in [("{}", false), ("[]", true), ("{", true)] {
            let bytes = serde_json::to_vec(&json!({"choices":[{},{"message":{"tool_calls":[
                {"function":{"name":"f","arguments":argument}},
                {"function":{"name":"g","arguments":"{}"}}
            ]}}]}))
            .unwrap();
            assert_eq!(chat_object(&bytes).unwrap().unwrap()["choices"], malformed);
        }
    }
}

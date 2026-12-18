use serde_json::Value;

/// MessagePack numbers retain their numeric type with JSON arbitrary precision enabled.
pub(crate) fn messagepack(value: &Value) -> Vec<u8> {
    struct NumberSafe<'a>(&'a Value);
    impl serde::Serialize for NumberSafe<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::{SerializeMap, SerializeSeq};
            match self.0 {
                Value::Null => serializer.serialize_unit(),
                Value::Bool(value) => serializer.serialize_bool(*value),
                Value::String(value) => serializer.serialize_str(value),
                Value::Number(value) => {
                    if let Some(number) = value.as_u64() {
                        serializer.serialize_u64(number)
                    } else if let Some(number) = value.as_i64() {
                        serializer.serialize_i64(number)
                    } else {
                        serializer.serialize_f64(value.as_f64().unwrap())
                    }
                }
                Value::Array(values) => {
                    let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                    for value in values {
                        sequence.serialize_element(&NumberSafe(value))?;
                    }
                    sequence.end()
                }
                Value::Object(values) => {
                    let mut map = serializer.serialize_map(Some(values.len()))?;
                    for (key, value) in values {
                        map.serialize_entry(key, &NumberSafe(value))?;
                    }
                    map.end()
                }
            }
        }
    }
    rmp_serde::to_vec_named(&NumberSafe(value)).unwrap()
}

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::Error, ser::SerializeSeq, Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;

fn fixed_hex<const N: usize, E: Error>(value: &str) -> Result<[u8; N], E> {
    parse_hex(value).map_err(|_| E::custom("invalid fixed hexadecimal value"))
}

pub(crate) fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    if value.len() != N * 2 || !lowercase_hex(value) {
        return Err(());
    }
    let mut bytes = [0u8; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| ())?;
    Ok(bytes)
}

fn lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

macro_rules! fixed_hex_codec {
    ($module:ident, $size:expr) => {
        pub(crate) mod $module {
            use super::*;
            pub fn serialize<S: Serializer>(
                value: &[u8; $size],
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&hex::encode(value))
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<[u8; $size], D::Error> {
                let value = String::deserialize(deserializer)?;
                fixed_hex(&value)
            }
        }
    };
}

fixed_hex_codec!(hex6, 6);
fixed_hex_codec!(hex16, 16);
fixed_hex_codec!(hex32, 32);
fixed_hex_codec!(hex48, 48);
fixed_hex_codec!(hex64, 64);

macro_rules! fixed_hex_vec_codec {
    ($module:ident, $size:expr) => {
        pub(crate) mod $module {
            use super::*;
            pub fn serialize<S: Serializer>(
                values: &[[u8; $size]],
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(&hex::encode(value))?;
                }
                sequence.end()
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Vec<[u8; $size]>, D::Error> {
                Vec::<String>::deserialize(deserializer)?
                    .iter()
                    .map(|value| fixed_hex(value))
                    .collect()
            }
        }
    };
}

fixed_hex_vec_codec!(hex32_vec, 32);
fixed_hex_vec_codec!(hex48_vec, 48);
fixed_hex_vec_codec!(hex64_vec, 64);

pub(crate) mod hex_bytes {
    use super::*;
    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.len() % 2 != 0 || !lowercase_hex(&value) {
            return Err(D::Error::custom("invalid hexadecimal bytes"));
        }
        hex::decode(value).map_err(|_| D::Error::custom("invalid hexadecimal bytes"))
    }
}

fn base64_bytes<E: Error>(value: &str) -> Result<Vec<u8>, E> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| E::custom("invalid base64 bytes"))?;
    if STANDARD.encode(&decoded) != value {
        return Err(E::custom("noncanonical base64 bytes"));
    }
    Ok(decoded)
}

pub(crate) mod base64_data {
    use super::*;
    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(value))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        base64_bytes(&String::deserialize(deserializer)?)
    }
}

pub(crate) mod base64_list {
    use super::*;
    pub fn serialize<S: Serializer>(values: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(values.len()))?;
        for value in values {
            sequence.serialize_element(&STANDARD.encode(value))?;
        }
        sequence.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|value| base64_bytes(value))
            .collect()
    }
}

pub(crate) mod tool_keys {
    use super::*;
    type Keys = BTreeMap<String, BTreeMap<String, [u8; 32]>>;
    pub fn serialize<S: Serializer>(keys: &Keys, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded: BTreeMap<_, BTreeMap<_, _>> = keys
            .iter()
            .map(|(tool, purposes)| {
                (
                    tool,
                    purposes
                        .iter()
                        .map(|(purpose, key)| (purpose, hex::encode(key)))
                        .collect(),
                )
            })
            .collect();
        encoded.serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Keys, D::Error> {
        let encoded = BTreeMap::<String, BTreeMap<String, String>>::deserialize(deserializer)?;
        encoded
            .into_iter()
            .map(|(tool, purposes)| {
                let purposes = purposes
                    .into_iter()
                    .map(|(purpose, key)| fixed_hex(&key).map(|key| (purpose, key)))
                    .collect::<Result<_, D::Error>>()?;
                Ok((tool, purposes))
            })
            .collect()
    }
}

use crate::crypto::decode_hex;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerContract {
    #[serde(with = "hex32")]
    pub dapp_id: [u8; 32],
    #[serde(with = "hex32")]
    pub account_id: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerIdentity {
    #[serde(with = "hex32")]
    pub network: [u8; 32],
    pub owner_contract: OwnerContract,
    #[serde(with = "hex32")]
    pub owner_pubkey: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnerContext {
    pub identity: OwnerIdentity,
    pub binding_hash: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerBindingRequest {
    pub v: u8,
    #[serde(with = "hex32")]
    pub network: [u8; 32],
    pub owner_contract: OwnerContract,
    #[serde(with = "hex32")]
    pub owner_pubkey: [u8; 32],
    #[serde(with = "hex32")]
    pub miner_pubkey: [u8; 32],
    #[serde(with = "hex32")]
    pub nonce: [u8; 32],
    pub owner_sig: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct OwnerBindingProof {
    v: u8,
    #[serde(with = "hex32")]
    network: [u8; 32],
    owner_contract: OwnerContract,
    #[serde(with = "hex32")]
    owner_pubkey: [u8; 32],
    #[serde(with = "hex32")]
    miner_pubkey: [u8; 32],
    #[serde(with = "hex32")]
    nonce: [u8; 32],
    #[serde(with = "hex32")]
    binding_hash: [u8; 32],
    owner_sig: String,
    miner_sig: String,
}

impl OwnerBindingProof {
    pub fn new(request: OwnerBindingRequest, binding_hash: [u8; 32], miner_sig: String) -> Self {
        Self {
            v: request.v,
            network: request.network,
            owner_contract: request.owner_contract,
            owner_pubkey: request.owner_pubkey,
            miner_pubkey: request.miner_pubkey,
            nonce: request.nonce,
            binding_hash,
            owner_sig: request.owner_sig,
            miner_sig,
        }
    }

    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    pub fn context(&self) -> OwnerContext {
        OwnerContext {
            identity: OwnerIdentity {
                network: self.network,
                owner_contract: self.owner_contract.clone(),
                owner_pubkey: self.owner_pubkey,
            },
            binding_hash: self.binding_hash,
        }
    }
}

mod hex32 {
    use super::*;
    use serde::{de::Error, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_hex(&text).map_err(|_| D::Error::custom("invalid hex32"))
    }
}

//! K1 account identities.

use crate::wire::Address;
use tee_market_api::k1;

const CODE_STORE: usize = 2;
#[cfg(feature = "nitro")]
const ORDER: usize = 3;
const WALLET: usize = 9;

/// Validate the complete K1 constructor preimage held in state.
pub fn valid_init(packages: &[u8]) -> bool {
    k1::shared_from_init(&[0; 32], packages).is_some()
}

fn account(packages: &[u8], package: usize, gosh: [u8; 32], salt: &[u8]) -> [u8; 32] {
    let mut preimage = b"AVM_ACCOUNT_ID".to_vec();
    preimage.extend_from_slice(&0u16.to_le_bytes());
    preimage.extend_from_slice(&packages[32 * package..32 * (package + 1)]);
    preimage.extend_from_slice(&gosh);
    preimage.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    preimage.extend_from_slice(salt);
    preimage.extend_from_slice(blake3::hash(packages).as_bytes());
    *blake3::hash(&preimage).as_bytes()
}

/// The contract with the deployer and miner code, in the GOSH DApp `gosh`.
pub fn code_store(packages: &[u8], gosh: [u8; 32]) -> Address {
    Address {
        dapp_id: gosh,
        account_id: account(packages, CODE_STORE, gosh, b"code_store"),
    }
}

/// The K1 order contract of a module `operator`, in the GOSH DApp `gosh`.
#[cfg(feature = "nitro")]
pub fn order(packages: &[u8], gosh: [u8; 32], operator: [u8; 32]) -> Address {
    Address {
        dapp_id: gosh,
        account_id: account(packages, ORDER, operator, b"miner.order"),
    }
}

/// The wallet of `key`, which lives in its own DApp, whose id is the wallet's account id.
pub fn wallet(packages: &[u8], gosh: [u8; 32], key: [u8; 32]) -> Address {
    let account_id = account(packages, WALLET, gosh, &key);
    Address {
        dapp_id: account_id,
        account_id,
    }
}

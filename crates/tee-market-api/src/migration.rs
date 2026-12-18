//! Wire formats for the one-time TVM import and its two signatures.

use alloc::vec::Vec;

use crate::{Address, Decode, DecodeError, Encode, Hash, PublicKey, Reader};

/// Largest Boosts state suffix: marker, captured key, phase tag, and record.
pub const BOOSTS_MIGRATION_RENT_BYTES: u128 = 4 + 32 + 1 + (4 * 32 + 3 * (4 + 32) + 1 + 16 + 16);

/// A TVM account with its workchain and 256-bit account id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TvmAccount {
    pub workchain: i32,
    pub account_id: Hash,
}

impl Encode for TvmAccount {
    fn encode(&self, out: &mut Vec<u8>) {
        self.workchain.to_le_bytes().encode(out);
        self.account_id.encode(out);
    }
}

impl Decode for TvmAccount {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            workchain: i32::from_le_bytes(r.get()?),
            account_id: r.get()?,
        })
    }
}

/// Source data verified by the service. Boost units and NACKL are separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoostsMigrationData {
    pub source_network: Hash,
    pub multifactor: TvmAccount,
    pub popit_game: TvmAccount,
    pub tvm_boost: TvmAccount,
    /// Finalized source state before withdrawal resets the old level.
    pub source_state: Hash,
    pub database_revision: Hash,
    pub bridge_reference: Hash,
    pub level: u8,
    pub boost_count: u128,
    pub required_nackl: u128,
}

impl Encode for BoostsMigrationData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.source_network.encode(out);
        self.multifactor.encode(out);
        self.popit_game.encode(out);
        self.tvm_boost.encode(out);
        self.source_state.encode(out);
        self.database_revision.encode(out);
        self.bridge_reference.encode(out);
        self.level.encode(out);
        self.boost_count.encode(out);
        self.required_nackl.encode(out);
    }
}

impl Decode for BoostsMigrationData {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let value = Self {
            source_network: r.get()?,
            multifactor: r.get()?,
            popit_game: r.get()?,
            tvm_boost: r.get()?,
            source_state: r.get()?,
            database_revision: r.get()?,
            bridge_reference: r.get()?,
            level: r.get()?,
            boost_count: r.get()?,
            required_nackl: r.get()?,
        };
        if value.level > crate::mamaboard::MAX_LEVEL {
            return Err(DecodeError::Invalid);
        }
        Ok(value)
    }
}

/// The service's signed data. The Wallet preimage opens the public key in the
/// already authenticated destination Wallet address for later Root accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBoostsMigration {
    pub wallet_key: PublicKey,
    pub wallet_package_id: Hash,
    pub wallet_init_hash: Hash,
    pub data: BoostsMigrationData,
    pub signature: [u8; 64],
}

impl SignedBoostsMigration {
    fn encode_record(&self, out: &mut Vec<u8>) {
        self.wallet_key.encode(out);
        self.wallet_package_id.encode(out);
        self.wallet_init_hash.encode(out);
        self.data.encode(out);
    }

    pub fn signing_bytes(&self, root: Address, wallet: Address, boosts: Address) -> Vec<u8> {
        let mut bytes = b"tee.market/boosts-migration-record/v1\0".to_vec();
        root.encode(&mut bytes);
        wallet.encode(&mut bytes);
        boosts.encode(&mut bytes);
        self.encode_record(&mut bytes);
        bytes
    }
}

impl Encode for SignedBoostsMigration {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_record(out);
        self.signature.encode(out);
    }
}

impl Decode for SignedBoostsMigration {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            wallet_key: r.get()?,
            wallet_package_id: r.get()?,
            wallet_init_hash: r.get()?,
            data: r.get()?,
            signature: r.get()?,
        })
    }
}

/// The service requests a signature over the same bytes from the AVM Wallet
/// owner and the TVM Multifactor's authorized owner. It checks both accounts'
/// actual authorization and consumes the challenge.
pub fn ownership_message(
    source_network: &Hash,
    multifactor: &TvmAccount,
    root: Address,
    wallet: Address,
    boosts: Address,
    challenge: &Hash,
) -> Vec<u8> {
    let mut bytes = b"tee.market/tvm-boosts-migration/v1\0".to_vec();
    source_network.encode(&mut bytes);
    multifactor.encode(&mut bytes);
    root.encode(&mut bytes);
    wallet.encode(&mut bytes);
    boosts.encode(&mut bytes);
    challenge.encode(&mut bytes);
    bytes
}

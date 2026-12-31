//! Fresh account-owned Wallet. A public address/nonce identity, not an
//! Ed25519 signing key, determines its immutable K1 route.
use alloc::{boxed::Box, vec::Vec};

use crate::{
    k1, Address, Decode, DecodeError, Encode, Hash, PublicKey, Reader, Shared, StreamCode,
    WalletState, ROLE_WALLET,
};

pub const ROLE_MULTISIG_WALLET: u8 = ROLE_WALLET | 0x80;
pub const OWNER_KEY_OFFSET: usize = crate::WALLET_KEY_OFFSET as usize;
/// Nonce (32), complete owner address (64), generation (8), registration
/// and module freshness flags (2).
pub const MULTISIG_AUTHORITY_BYTES: usize = 32 + 64 + 8 + 1 + 1;

pub use crate::method::{
    WALLET_INIT_MULTISIG as INIT_MULTISIG, WALLET_SET_OPERATIONAL_KEY as SET_OPERATIONAL_KEY,
};
pub const OPERATIONAL_NONCE_FUTURE_S: u64 = 300;
pub const OPERATIONAL_KEY_EVENT: &str = "tee.wallet.operational_key";
pub const OPERATIONAL_KEY_EVENT_CLASS: u64 = 0x7dfd9dd7fd23d4fb;

/// Immutable deployment identity used as the K1 salt. The constructor choice
/// is also committed so a public submitter can't choose another Boosts mode
/// for the same target address. This is a public identifier, NOT a signing key.
pub fn multisig_identity(owner: Address, deployment_nonce: &Hash, migrate_boosts: bool) -> Hash {
    let mut preimage = Vec::with_capacity(32 + 64 + 32 + 1);
    preimage.extend_from_slice(b"tee.market.wallet.identity.v1\0");
    preimage.extend_from_slice(&owner.0);
    preimage.extend_from_slice(deployment_nonce);
    preimage.push(u8::from(migrate_boosts));
    crate::blake3::hash(&preimage)
}

pub fn multisig_wallet(shared: &Shared, owner: Address, nonce: &Hash, migrate: bool) -> Address {
    k1::wallet(shared, &multisig_identity(owner, nonce, migrate))
}

pub fn valid_owner(owner: Address, wallet: Address) -> bool {
    owner != wallet && owner.dapp_id() != [0; 32] && owner.account_id() != [0; 32]
}

/// Build the registered selected-code ACDP constructor outside the K1
/// preimage. Any external submitter may fund/sign this inert deployment;
/// the submitter is not the owner or the initial operational signer.
/// Canonical sorted native event fields: nonce, migration choice, owner.
pub fn multisig_deploy_body(
    code: &StreamCode,
    shared: &Shared,
    owner: Address,
    nonce: &Hash,
    migrate: bool,
) -> Option<Vec<u8>> {
    let identity = multisig_identity(owner, nonce, migrate);
    if identity == [0; 32]
        || code.package_id != shared.ids.packages.wallet
        || !valid_owner(owner, k1::wallet(shared, &identity))
    {
        return None;
    }
    let mut body = k1::deploy_envelope(code, &shared.gosh, &identity, &k1::shared_init(shared));
    let mut meta = Vec::new();
    meta.extend_from_slice(&3u16.to_le_bytes());
    meta.extend_from_slice(&[0, 0]);
    for (name, kind, value) in [
        (b"deployment_nonce".as_slice(), 7u8, nonce.as_slice()),
        (
            b"migrate_boosts".as_slice(),
            2u8,
            &u64::from(migrate).to_le_bytes(),
        ),
        (b"wallet_owner".as_slice(), 8u8, owner.0.as_slice()),
    ] {
        meta.extend_from_slice(&(name.len() as u16).to_le_bytes());
        meta.push(kind);
        meta.extend_from_slice(&(value.len() as u16).to_le_bytes());
        meta.extend_from_slice(name);
        meta.extend_from_slice(value);
    }
    body[284..286].copy_from_slice(&(meta.len() as u16).to_le_bytes());
    body.extend_from_slice(&meta);
    Some(body)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultisigAuthority {
    pub owner: Address,
    pub deployment_nonce: Hash,
    /// Zero disables ordinary AVM external admission, not internal receipts.
    pub operational_key: PublicKey,
    /// Diagnostic freshness of a registration for the current operational key.
    /// No business authorization gate; existing registrations and accepted work
    /// remain valid according to their ordinary rules. Preserve this stored byte.
    pub registration_current: bool,
    pub key_generation: u64,
    pub module_current: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    Single,
    Multisig(MultisigAuthority),
}

impl Authority {
    pub fn operational_key(self, identity: PublicKey) -> Option<PublicKey> {
        let key = match self {
            Self::Single => identity,
            Self::Multisig(auth) => auth.operational_key,
        };
        (key != [0; 32]).then_some(key)
    }
}

/// Existing role4 encoding is unchanged. Role0x84 has Shared and native
/// signing slot, then nonce, owner, generation, registration/module freshness
/// flags and v5 tail.
/// The stable K1 identity is derived from these immutable fields, not stored
/// a second time and never paired with a private signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletAccount {
    Wallet(Box<WalletState>),
    MultisigWallet(Box<WalletState>, MultisigAuthority),
}

impl WalletAccount {
    pub fn from_parts(state: Box<WalletState>, auth: Authority) -> Self {
        match auth {
            Authority::Single => Self::Wallet(state),
            Authority::Multisig(owner) => Self::MultisigWallet(state, owner),
        }
    }

    pub fn into_parts(self) -> (Box<WalletState>, Authority) {
        match self {
            Self::Wallet(state) => (state, Authority::Single),
            Self::MultisigWallet(state, auth) => (state, Authority::Multisig(auth)),
        }
    }

    pub fn wallet(&self) -> &WalletState {
        match self {
            Self::Wallet(state) | Self::MultisigWallet(state, _) => state,
        }
    }

    pub fn authority(&self) -> Authority {
        match self {
            Self::Wallet(_) => Authority::Single,
            Self::MultisigWallet(_, auth) => Authority::Multisig(*auth),
        }
    }
}

impl Encode for WalletAccount {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Wallet(w) => {
                ROLE_WALLET.encode(out);
                w.encode(out);
            }
            Self::MultisigWallet(w, auth) => {
                ROLE_MULTISIG_WALLET.encode(out);
                w.shared.encode(out);
                auth.operational_key.encode(out);
                auth.deployment_nonce.encode(out);
                auth.owner.encode(out);
                auth.key_generation.encode(out);
                auth.registration_current.encode(out);
                auth.module_current.encode(out);
                let legacy = w.to_bytes();
                out.extend_from_slice(&legacy[OWNER_KEY_OFFSET - 1 + 32..]);
            }
        }
    }
}

impl Decode for WalletAccount {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.get::<u8>()? {
            ROLE_WALLET => Ok(Self::Wallet(Box::new(r.get()?))),
            ROLE_MULTISIG_WALLET => {
                let shared = r.bytes(OWNER_KEY_OFFSET - 1)?;
                let operational_key = r.get()?;
                let deployment_nonce = r.get()?;
                let owner = r.get()?;
                let key_generation: u64 = r.get()?;
                let registration_current: bool = r.get()?;
                let module_current: bool = r.get()?;
                let mut legacy = Vec::with_capacity(shared.len() + 32 + r.remaining());
                legacy.extend_from_slice(shared);
                [0u8; 32].encode(&mut legacy);
                legacy.extend_from_slice(r.bytes(r.remaining())?);
                let mut w = WalletState::from_bytes(&legacy)?;
                w.key = multisig_identity(owner, &deployment_nonce, w.migrate_boosts);
                if w.key == [0; 32]
                    || !valid_owner(owner, k1::wallet(&w.shared, &w.key))
                    || (key_generation == 0 && operational_key != [0; 32])
                    || (module_current && (operational_key == [0; 32] || w.module.is_none()))
                    || (registration_current
                        && (operational_key == [0; 32] || w.registration.is_none()))
                {
                    return Err(DecodeError::Invalid);
                }
                Ok(Self::MultisigWallet(
                    Box::new(w),
                    MultisigAuthority {
                        owner,
                        deployment_nonce,
                        operational_key,
                        registration_current,
                        key_generation,
                        module_current,
                    },
                ))
            }
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Current authority's public identity. It is not a transferable authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletAuthorityRef {
    pub wallet_id: Hash,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletAuthorityProof {
    pub wallet_id: Hash,
    pub owner: Address,
    pub deployment_nonce: Hash,
    pub migrate_boosts: bool,
    pub operational_key: PublicKey,
    pub generation: u64,
}
impl WalletAuthorityProof {
    pub fn canonical_wallet(&self, shared: &Shared) -> Option<Address> {
        let wallet = k1::wallet(shared, &self.wallet_id);
        (self.wallet_id != [0; 32]
            && self.wallet_id
                == multisig_identity(self.owner, &self.deployment_nonce, self.migrate_boosts)
            && valid_owner(self.owner, wallet))
        .then_some(wallet)
    }
}

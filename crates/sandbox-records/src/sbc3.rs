//! GOSH Sandbox §4: the SBC3 certificate, its W4 carrier and the fixed
//! identities (K1 addresses, scope, direct create label, daughter
//! REPORT_DATA).

use crate::crypto::{sha256, verify_strict};
use crate::records::{NetworkRelease, A64};
use crate::{Error, Result};
use alloc::vec::Vec;
use tee_market_api::{k1, Shared};

pub const MAGIC: [u8; 4] = *b"SBC3";
pub const LEASE_DELIVERED: u8 = 1;
pub const ACCOUNT_FINAL: u8 = 2;
pub const PREIMAGE_LEN: usize = 123;
pub const CERT_LEN: usize = 187;
/// The W3 registration W4 stamps (G12 `registration`).
pub const REGISTRATION_LEN: usize = 113;
/// registration[113] || subject:u64le || certificate[187].
pub const CARRIER_LEN: usize = REGISTRATION_LEN + 8 + CERT_LEN;
pub const SCOPE_DOMAIN: &[u8] = b"gosh-sandbox/cert/v3";
pub const RENTAL_CORRELATION_DOMAIN: &[u8] = b"gosh-sandbox/candidate";
pub const ATTEST_DOMAIN: &[u8] = b"gosh-sandbox/daughter-attest";
pub const RECOVERY_DOMAIN: &[u8] = b"gosh-sandbox/recovery";
/// The inference-wallet recovery capsule: enc[32] || ciphertext[48] (GOSH Sandbox §5).
pub const CAPSULE_LEN: usize = 80;
pub const ORDER_SALT_PREFIX: &[u8] = b"sandbox.order";
/// GOSH Sandbox §4: the K1 salt of the per-seller service.
pub const SERVICE_SALT: &[u8] = b"tee.sandbox";
/// The market's native K1 package vector (`tee_market_api::k1`).
pub const VECTOR_LEN: usize = k1::IDS_LEN;
pub const CONFIGURED_VECTOR_LEN: usize = k1::CONFIGURED_INIT_LEN;
pub use k1::PackageIds as Vector;
/// Length on a fresh market. A retained release includes the full K1 suffix too.
pub const SERVICE_INIT_LEN: usize = 64 + VECTOR_LEN + 32 + 32;
pub const CONFIGURED_SERVICE_INIT_LEN: usize = 128 + CONFIGURED_VECTOR_LEN;
pub const STAGE_BOOT: u8 = 0;
pub const STAGE_SESSION: u8 = 1;

/// The 123-byte preimage: magic, kind, scope, subject (always 0, u64be),
/// issued_at (u64be), digest, aux, six zero bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preimage {
    pub kind: u8,
    pub scope: [u8; 32],
    pub issued_at: u64,
    pub digest: [u8; 32],
    /// The delivering seller wallet public key.
    pub aux: [u8; 32],
}

impl Preimage {
    pub fn to_bytes(&self) -> [u8; PREIMAGE_LEN] {
        let mut p = [0u8; PREIMAGE_LEN];
        p[..4].copy_from_slice(&MAGIC);
        p[4] = self.kind;
        p[5..37].copy_from_slice(&self.scope);
        // 37..45: subject, zero.
        p[45..53].copy_from_slice(&self.issued_at.to_be_bytes());
        p[53..85].copy_from_slice(&self.digest);
        p[85..117].copy_from_slice(&self.aux);
        // 117..123: zero.
        p
    }

    /// The exact layout with kind 1 or 2, subject 0 and zero padding.
    pub fn parse(p: &[u8]) -> Result<Self> {
        let p: &[u8; PREIMAGE_LEN] = p.try_into().map_err(|_| Error::Malformed)?;
        if p[..4] != MAGIC
            || !matches!(p[4], LEASE_DELIVERED | ACCOUNT_FINAL)
            || p[37..45] != [0; 8]
            || p[117..] != [0; 6]
        {
            return Err(Error::Malformed);
        }
        Ok(Preimage {
            kind: p[4],
            scope: arr(&p[5..37]),
            issued_at: u64::from_be_bytes(arr(&p[45..53])),
            digest: arr(&p[53..85]),
            aux: arr(&p[85..117]),
        })
    }
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(b);
    out
}

/// The 187-byte certificate: preimage || Ed25519 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub preimage: Preimage,
    pub signature: [u8; 64],
}

impl Certificate {
    pub fn to_bytes(&self) -> [u8; CERT_LEN] {
        let mut c = [0u8; CERT_LEN];
        c[..PREIMAGE_LEN].copy_from_slice(&self.preimage.to_bytes());
        c[PREIMAGE_LEN..].copy_from_slice(&self.signature);
        c
    }

    pub fn parse(c: &[u8]) -> Result<Self> {
        if c.len() != CERT_LEN {
            return Err(Error::Malformed);
        }
        Ok(Certificate {
            preimage: Preimage::parse(&c[..PREIMAGE_LEN])?,
            signature: arr(&c[PREIMAGE_LEN..]),
        })
    }

    /// Strict Ed25519 under the stamped parent key over SHA-256(preimage).
    pub fn verify(&self, parent_key: &[u8; 32]) -> bool {
        verify_strict(
            parent_key,
            &sha256(&self.preimage.to_bytes()),
            &self.signature,
        )
    }
}

/// The W3 registration bytes that W4 stamps: miner_pubkey, tls_spki_sha256,
/// platform, release_id, issued_at and expires_at (u64le).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration(pub [u8; REGISTRATION_LEN]);

impl Registration {
    pub fn miner_pubkey(&self) -> [u8; 32] {
        arr(&self.0[..32])
    }

    pub fn issued_at(&self) -> u64 {
        u64::from_le_bytes(arr(&self.0[97..105]))
    }

    pub fn expires_at(&self) -> u64 {
        u64::from_le_bytes(arr(&self.0[105..113]))
    }

    /// Session.parent_identity_sha256: SHA-256 of the first 97 raw bytes.
    pub fn identity_sha256(&self) -> [u8; 32] {
        sha256(&self.0[..97])
    }
}

/// The content of the W4 `stream.invoice` ABI bytes value for the open
/// order: registration || subject (u64le, 0) || certificate, followed for
/// kind 1 by the Delivery opening as one u32le-length-prefixed field; kind 2
/// has no trailer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carrier<'a> {
    pub registration: Registration,
    /// The raw certificate; `Certificate::parse` checks it.
    pub certificate: [u8; CERT_LEN],
    pub delivery: Option<&'a [u8]>,
}

impl<'a> Carrier<'a> {
    pub fn parse(content: &'a [u8]) -> Result<Self> {
        if content.len() < CARRIER_LEN || content[113..121] != [0; 8] {
            return Err(Error::Malformed);
        }
        let certificate: [u8; CERT_LEN] = arr(&content[121..CARRIER_LEN]);
        let rest = &content[CARRIER_LEN..];
        let delivery = if certificate[4] == LEASE_DELIVERED {
            let len = rest
                .get(..4)
                .map(|l| u32::from_le_bytes(arr(l)) as usize)
                .ok_or(Error::Malformed)?;
            if rest.len() - 4 != len {
                return Err(Error::Malformed);
            }
            Some(&rest[4..])
        } else if rest.is_empty() {
            None
        } else {
            return Err(Error::Malformed);
        };
        Ok(Carrier {
            registration: Registration(arr(&content[..REGISTRATION_LEN])),
            certificate,
            delivery,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(CARRIER_LEN + 4);
        o.extend_from_slice(&self.stamped());
        if let Some(d) = self.delivery {
            o.extend_from_slice(&(d.len() as u32).to_le_bytes());
            o.extend_from_slice(d);
        }
        o
    }

    /// The raw stamped 113+8+187 envelope, without the outer length or the
    /// Delivery trailer.
    pub fn stamped(&self) -> [u8; CARRIER_LEN] {
        let mut o = [0u8; CARRIER_LEN];
        o[..REGISTRATION_LEN].copy_from_slice(&self.registration.0);
        o[121..].copy_from_slice(&self.certificate);
        o
    }
}

/// Scope = SHA-256("gosh-sandbox/cert/v3" || 00 || network || order || seller wallet).
pub fn scope(network: &[u8; 32], order: &A64, seller_wallet: &A64) -> [u8; 32] {
    let mut p = Vec::with_capacity(SCOPE_DOMAIN.len() + 1 + 160);
    p.extend_from_slice(SCOPE_DOMAIN);
    p.push(0);
    p.extend_from_slice(network);
    p.extend_from_slice(order);
    p.extend_from_slice(seller_wallet);
    sha256(&p)
}

/// The original rental correlation of GOSH Sandbox §3: the label of the direct VLEK provider
/// create, one per order and its selected seller.
pub fn rental_correlation(network: &[u8; 32], order: &A64, seller_wallet: &A64) -> [u8; 32] {
    let mut p = Vec::with_capacity(RENTAL_CORRELATION_DOMAIN.len() + 1 + 160);
    p.extend_from_slice(RENTAL_CORRELATION_DOMAIN);
    p.push(0);
    p.extend_from_slice(network);
    p.extend_from_slice(order);
    p.extend_from_slice(seller_wallet);
    sha256(&p)
}

/// The recovery capsule AAD of GOSH Sandbox §5: ASCII gosh-sandbox/recovery || 00 || network
/// || full order address.
pub fn recovery_aad(network: &[u8; 32], order: &A64) -> [u8; 21 + 1 + 96] {
    let mut p = [0u8; 21 + 1 + 96];
    p[..21].copy_from_slice(RECOVERY_DOMAIN);
    p[22..54].copy_from_slice(network);
    p[54..].copy_from_slice(order);
    p
}

/// Daughter REPORT_DATA = SHA-256("gosh-sandbox/daughter-attest" || 00 ||
/// stage || challenge || H(record)) || 32 zero bytes; stage 0 Boot, 1 Session.
pub fn report_data(stage: u8, challenge: &[u8; 32], record_sha256: &[u8; 32]) -> [u8; 64] {
    let mut p = Vec::with_capacity(ATTEST_DOMAIN.len() + 66);
    p.extend_from_slice(ATTEST_DOMAIN);
    p.push(0);
    p.push(stage);
    p.extend_from_slice(challenge);
    p.extend_from_slice(record_sha256);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sha256(&p));
    out
}

/// K1 market of a network and its constructor bytes.
pub fn shared(network: &[u8; 32], vector: &[u8]) -> Result<Shared> {
    k1::shared_from_init(network, vector).ok_or(Error::Malformed)
}

/// The K1 wallet of `key` (customer or seller wallet).
pub fn wallet(network: &[u8; 32], vector: &[u8], key: &[u8; 32]) -> Result<A64> {
    Ok(k1::wallet(&shared(network, vector)?, key).0)
}

/// The K1 order contract of the module operator with account id `operator`.
pub fn operator_order(network: &[u8; 32], vector: &[u8], operator: &[u8; 32]) -> Result<A64> {
    Ok(k1::order_of(&shared(network, vector)?, operator).0)
}

impl NetworkRelease {
    /// The seller wallet of `seller_pubkey` on this release's network.
    pub fn seller_wallet(&self, seller_pubkey: &[u8; 32]) -> Result<A64> {
        wallet(&self.network, &self.market_package_vector, seller_pubkey)
    }
}

/// Order salt: ASCII "sandbox.order" || nonce[32].
pub fn order_salt(nonce: &[u8; 32]) -> [u8; 45] {
    let mut s = [0u8; 45];
    s[..13].copy_from_slice(ORDER_SALT_PREFIX);
    s[13..].copy_from_slice(nonce);
    s
}

/// The K1 account id with an empty ui_name, from the BLAKE3 init-data hash
/// (`k1::account_id` takes the init bytes; R2 has only their hash).
pub fn account_id(
    package: &[u8; 32],
    owner: &[u8; 32],
    salt: &[u8],
    init_hash: &[u8; 32],
) -> [u8; 32] {
    let mut p = Vec::with_capacity(116 + salt.len());
    p.extend_from_slice(b"AVM_ACCOUNT_ID");
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(package);
    p.extend_from_slice(owner);
    p.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    p.extend_from_slice(salt);
    p.extend_from_slice(init_hash);
    crate::crypto::blake3(&p)
}

/// The full originator address of an independent order: owner the customer
/// key, salt `sandbox.order || nonce`, DApp id = account id.
pub fn order_address(
    order_package: &[u8; 32],
    customer_pubkey: &[u8; 32],
    nonce: &[u8; 32],
    init_hash: &[u8; 32],
) -> A64 {
    let id = account_id(
        order_package,
        customer_pubkey,
        &order_salt(nonce),
        init_hash,
    );
    let mut a = [0u8; 64];
    a[..32].copy_from_slice(&id);
    a[32..].copy_from_slice(&id);
    a
}

/// ServiceInit (GOSH Sandbox §4): network[32], GOSH DApp id[32] (the same
/// bytes), the K1 package vector, seller key[32], order package[32].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceInit {
    pub network: [u8; 32],
    pub vector: Vector,
    pub seller_key: [u8; 32],
    pub order_package: [u8; 32],
}

impl ServiceInit {
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.network.as_slice(),
            &self.network,
            &self.vector,
            &self.seller_key,
            &self.order_package,
        ]
        .concat()
    }

    /// The two network fields must agree. K1 authenticates the complete intervening vector.
    pub fn parse(b: &[u8]) -> Result<Self> {
        if !matches!(b.len(), SERVICE_INIT_LEN | CONFIGURED_SERVICE_INIT_LEN)
            || b[..32] != b[32..64]
        {
            return Err(Error::Malformed);
        }
        let v = b.len() - 64;
        Ok(ServiceInit {
            network: arr(&b[..32]),
            vector: Vector::parse(&b[64..v]).map_err(|_| Error::Malformed)?,
            seller_key: arr(&b[v..v + 32]),
            order_package: arr(&b[v + 32..]),
        })
    }

    /// The K1 seller wallet, the service's owner.
    pub fn seller_wallet(&self) -> Result<A64> {
        wallet(&self.network, &self.vector, &self.seller_key)
    }

    /// The service's full K1 address (GOSH Sandbox X2, "Seller Service address"): the external
    /// committed-code originator deploy with owner_id the seller key, salt `tee.sandbox`, empty
    /// ui_name and init these bytes; the full address is account_id || account_id, an
    /// independent originator DApp.
    pub fn address(&self, service_package: &[u8; 32]) -> Result<A64> {
        let id = k1::account_id(
            service_package,
            &self.seller_key,
            SERVICE_SALT,
            &self.to_bytes(),
        );
        let mut a = [0u8; 64];
        a[..32].copy_from_slice(&id);
        a[32..].copy_from_slice(&id);
        Ok(a)
    }
}

/// Stable owner-Wallet Service deployment. V1 ServiceInit remains byte-for-byte unchanged.
pub const STABLE_SERVICE_PREFIX: [u8; 4] = *b"SVC2";
pub const STABLE_SERVICE_SALT: &[u8] = b"tee.sandbox.v2";
pub const STABLE_SERVICE_INIT_LEN: usize = SERVICE_INIT_LEN + 4;
pub const CONFIGURED_STABLE_SERVICE_INIT_LEN: usize = CONFIGURED_SERVICE_INIT_LEN + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StableServiceInit {
    pub network: [u8; 32],
    pub vector: Vector,
    pub seller_wallet_id: [u8; 32],
    pub order_package: [u8; 32],
}
impl StableServiceInit {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = STABLE_SERVICE_PREFIX.to_vec();
        b.extend_from_slice(
            &ServiceInit {
                network: self.network,
                vector: self.vector,
                seller_key: self.seller_wallet_id,
                order_package: self.order_package,
            }
            .to_bytes(),
        );
        b
    }
    pub fn parse(b: &[u8]) -> Result<Self> {
        if !matches!(
            b.len(),
            STABLE_SERVICE_INIT_LEN | CONFIGURED_STABLE_SERVICE_INIT_LEN
        ) {
            return Err(Error::Malformed);
        }
        let v = ServiceInit::parse(
            b.strip_prefix(&STABLE_SERVICE_PREFIX)
                .ok_or(Error::Malformed)?,
        )?;
        Ok(Self {
            network: v.network,
            vector: v.vector,
            seller_wallet_id: v.seller_key,
            order_package: v.order_package,
        })
    }
    pub fn seller_wallet(&self) -> Result<A64> {
        wallet(&self.network, &self.vector, &self.seller_wallet_id)
    }
    /// A child in the actual seller Wallet DApp. Neither owner nor salt changes
    /// when the owner's operational key rotates.
    pub fn address(&self, service_package: &[u8; 32]) -> Result<A64> {
        let wallet = self.seller_wallet()?;
        let owner: [u8; 32] = wallet[32..].try_into().map_err(|_| Error::Malformed)?;
        let id = k1::account_id(
            service_package,
            &owner,
            STABLE_SERVICE_SALT,
            &self.to_bytes(),
        );
        let mut a = wallet;
        a[32..].copy_from_slice(&id);
        Ok(a)
    }
}

/// Strict length+prefix dispatch; old init data is never reinterpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceIdentityInit {
    Legacy(ServiceInit),
    Stable(StableServiceInit),
}
impl ServiceIdentityInit {
    pub fn parse(b: &[u8]) -> Result<Self> {
        match b.len() {
            SERVICE_INIT_LEN | CONFIGURED_SERVICE_INIT_LEN => {
                ServiceInit::parse(b).map(Self::Legacy)
            }
            STABLE_SERVICE_INIT_LEN | CONFIGURED_STABLE_SERVICE_INIT_LEN => {
                StableServiceInit::parse(b).map(Self::Stable)
            }
            _ => Err(Error::Malformed),
        }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Legacy(v) => v.to_bytes(),
            Self::Stable(v) => v.to_bytes(),
        }
    }
    pub fn seller_wallet(&self) -> Result<A64> {
        match self {
            Self::Legacy(v) => v.seller_wallet(),
            Self::Stable(v) => v.seller_wallet(),
        }
    }
    pub fn address(&self, service_package: &[u8; 32]) -> Result<A64> {
        match self {
            Self::Legacy(v) => v.address(service_package),
            Self::Stable(v) => v.address(service_package),
        }
    }
}

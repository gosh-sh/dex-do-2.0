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
pub type Vector = [u8; VECTOR_LEN];
pub const SERVICE_INIT_LEN: usize = 64 + VECTOR_LEN + 32 + 32 + 64;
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

/// K1 `Shared` of a network and its package vector.
pub fn shared(network: &[u8; 32], vector: &Vector) -> Result<Shared> {
    Ok(k1::shared(
        network,
        &k1::ids_of(vector).ok_or(Error::Malformed)?,
    ))
}

/// The K1 wallet of `key` (customer or seller wallet).
pub fn wallet(network: &[u8; 32], vector: &Vector, key: &[u8; 32]) -> Result<A64> {
    Ok(k1::wallet(&shared(network, vector)?, key).0)
}

/// The K1 order contract of the module operator with account id `operator`.
pub fn operator_order(network: &[u8; 32], vector: &Vector, operator: &[u8; 32]) -> Result<A64> {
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
/// bytes), the K1 package vector, seller key[32], order package[32],
/// sponsor[64].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceInit {
    pub network: [u8; 32],
    pub vector: Vector,
    pub seller_key: [u8; 32],
    pub order_package: [u8; 32],
    pub sponsor: A64,
}

impl ServiceInit {
    pub fn to_bytes(&self) -> [u8; SERVICE_INIT_LEN] {
        let mut b = [0u8; SERVICE_INIT_LEN];
        b[..32].copy_from_slice(&self.network);
        b[32..64].copy_from_slice(&self.network);
        const V: usize = 64 + VECTOR_LEN;
        b[64..V].copy_from_slice(&self.vector);
        b[V..V + 32].copy_from_slice(&self.seller_key);
        b[V + 32..V + 64].copy_from_slice(&self.order_package);
        b[V + 64..].copy_from_slice(&self.sponsor);
        b
    }

    /// Exactly SERVICE_INIT_LEN bytes whose two network fields are equal and whose reserved
    /// sponsor bytes are zero.
    pub fn parse(b: &[u8]) -> Result<Self> {
        const V: usize = 64 + VECTOR_LEN;
        // GOSH Sandbox §4: reserved[64]=zero, the retained ServiceBinding sponsor.
        if b.len() != SERVICE_INIT_LEN || b[..32] != b[32..64] || b[V + 64..] != [0; 64] {
            return Err(Error::Malformed);
        }
        Ok(ServiceInit {
            network: arr(&b[..32]),
            vector: arr(&b[64..V]),
            seller_key: arr(&b[V..V + 32]),
            order_package: arr(&b[V + 32..V + 64]),
            sponsor: arr(&b[V + 64..]),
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

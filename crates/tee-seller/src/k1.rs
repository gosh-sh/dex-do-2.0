//! The addresses of the market's contracts (`TEE_Market.md` K1).

use sha2::{Digest, Sha256};
use tee_market_api::k1::{shared_from_init, CONFIGURED_INIT_LEN, IDS_LEN};

/// The complete K1 address preimage used by contracts that share the package tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageIds {
    Legacy([u8; 320]),
    WithCatalog([u8; 352]),
    WithRoot([u8; tee_market_api::k1::CONFIGURED_INIT_LEN]),
}

impl PackageIds {
    /// Read the lowercase hex K1 preimage pinned by the image.
    pub fn from_hex(text: &str) -> Option<Self> {
        use crate::state::decode_hex;
        let packages = match text.len() / 2 {
            CONFIGURED_INIT_LEN => Self::WithRoot(decode_hex(text).ok()?),
            IDS_LEN => Self::WithCatalog(decode_hex(text).ok()?),
            _ => Self::Legacy(decode_hex(text).ok()?),
        };
        shared_from_init(&[0; 32], packages.as_ref())?;
        Some(packages)
    }
}

impl AsRef<[u8]> for PackageIds {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Legacy(ids) => ids,
            Self::WithCatalog(ids) => ids,
            Self::WithRoot(init) => init,
        }
    }
}

/// The index of each package in [`PackageIds`].
const BOOK: usize = 0;
const CODE_STORE: usize = 2;
const PARAMETERS: usize = 5;
const VERIFIER_NITRO: usize = 6;
const VERIFIER_SNP: usize = 7;
const VERIFIER_TDX: usize = 8;
const WALLET: usize = 9;

/// The salt of the book of a canonical model and flags 0 (N2).
pub fn book_salt(model: &str) -> Vec<u8> {
    [
        &b"market.book"[..],
        &Sha256::digest(model),
        &0u64.to_be_bytes(),
    ]
    .concat()
}

/// The AVM account id of a contract of the package at `package` with an empty `ui_name` and the
/// package ids as its init data.
fn account(packages: &PackageIds, package: usize, owner: &[u8; 32], salt: &[u8]) -> [u8; 32] {
    let packages = packages.as_ref();
    let account = blake3::hash(
        &[
            &b"AVM_ACCOUNT_ID\0\0"[..],
            &packages[package * 32..][..32],
            owner,
            &(salt.len() as u16).to_le_bytes(),
            salt,
            blake3::hash(packages).as_bytes(),
        ]
        .concat(),
    );
    *account.as_bytes()
}

/// A contract in its own DApp, whose id is its account id.
fn own_dapp(account: [u8; 32]) -> [u8; 64] {
    [account; 2].concat().try_into().expect("64 bytes")
}

/// A contract in the GOSH DApp `gosh`.
fn gosh_dapp(gosh: &[u8; 32], salt: &[u8], packages: &PackageIds, package: usize) -> [u8; 64] {
    let account = account(packages, package, gosh, salt);
    [*gosh, account].concat().try_into().expect("64 bytes")
}

/// The book of a canonical model and flags 0, in the network of the GOSH DApp `gosh`. Its DApp id is
/// its account id.
pub fn book(packages: &PackageIds, gosh: &[u8; 32], model: &str) -> [u8; 64] {
    own_dapp(account(packages, BOOK, gosh, &book_salt(model)))
}

/// The book of the model whose SHA-256 is `model_hash`, as a listing names it (N3).
pub fn book_of_hash(packages: &PackageIds, gosh: &[u8; 32], model_hash: &[u8; 32]) -> [u8; 64] {
    let salt = [&b"market.book"[..], model_hash, &0u64.to_be_bytes()].concat();
    own_dapp(account(packages, BOOK, gosh, &salt))
}

/// The wallet of the key `key`, in the user's DApp, whose id is its account id.
pub fn wallet(packages: &PackageIds, gosh: &[u8; 32], key: &[u8; 32]) -> [u8; 64] {
    own_dapp(account(packages, WALLET, gosh, key))
}

/// The parameters contract.
pub fn parameters(packages: &PackageIds, gosh: &[u8; 32]) -> [u8; 64] {
    gosh_dapp(gosh, b"parameters", packages, PARAMETERS)
}

/// B §5, K1. The multisig's canonical mining root in the GOSH DApp.
pub(crate) fn mining_root(packages: &PackageIds, gosh: &[u8; 32]) -> Option<[u8; 64]> {
    use tee_market_api::k1;
    Some(k1::mining_root(&k1::shared_from_init(gosh, packages.as_ref())?).0)
}

/// The contract with the deployer and miner code.
pub fn code_store(packages: &PackageIds, gosh: &[u8; 32]) -> [u8; 64] {
    gosh_dapp(gosh, b"code_store", packages, CODE_STORE)
}

/// The verifier contract of the platform `snp` or `tdx`.
pub fn verifier(packages: &PackageIds, gosh: &[u8; 32], platform: &str) -> Option<[u8; 64]> {
    let (salt, package): (&[u8], _) = match platform {
        "snp" => (b"tee.verifier.snp", VERIFIER_SNP),
        "tdx" => (b"tee.verifier.tdx", VERIFIER_TDX),
        _ => return None,
    };
    Some(gosh_dapp(gosh, salt, packages, package))
}

/// The Nitro verifier contract (D1, V12).
pub fn nitro_verifier(packages: &PackageIds, gosh: &[u8; 32]) -> [u8; 64] {
    gosh_dapp(gosh, b"tee.verifier.nitro", packages, VERIFIER_NITRO)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packages() -> PackageIds {
        let packages: Vec<u8> = (1..=10).flat_map(|id| [id; 32]).collect();
        PackageIds::Legacy(packages.try_into().unwrap())
    }

    /// The account id of one K1 row, its preimage spelled out.
    fn row(package: u8, owner: [u8; 32], salt: &[u8]) -> [u8; 32] {
        let mut preimage = b"AVM_ACCOUNT_ID".to_vec();
        preimage.extend(0u16.to_le_bytes());
        preimage.extend([package; 32]);
        preimage.extend(owner);
        preimage.extend((salt.len() as u16).to_le_bytes());
        preimage.extend(salt);
        preimage.extend(blake3::hash(packages().as_ref()).as_bytes());
        *blake3::hash(&preimage).as_bytes()
    }

    /// Against an implementation of K1 of its own, in Python.
    #[test]
    fn k1_the_book_of_a_model() {
        let address = book(&packages(), &[0x0a; 32], "canonical");
        let account = "9e033804b46698c07bc04dd8f87f844036ce2aca16e2312770967c77a6540efb";
        assert_eq!(hex::encode(address), account.repeat(2));
    }

    #[test]
    fn adding_the_catalog_changes_existing_addresses() {
        let legacy = packages();
        let mut ids = [11; 352];
        ids[..320].copy_from_slice(legacy.as_ref());
        let gosh = [0x0a; 32];
        let key = [0x0b; 32];
        let extended = PackageIds::WithCatalog(ids);
        assert_ne!(wallet(&legacy, &gosh, &key), wallet(&extended, &gosh, &key));
        assert_ne!(code_store(&legacy, &gosh), code_store(&extended, &gosh));
    }

    /// K1: a wallet is in its own DApp with its key as the salt; the parameters contract, the
    /// contract with the deployer and miner code and the verifier contracts are in the GOSH DApp
    /// with their ASCII salts, each with the id of its own package.
    #[test]
    fn k1_the_wallet_and_the_contracts_of_the_gosh_dapp() {
        let (gosh, key) = ([0x0a; 32], [0x0b; 32]);
        let wallet_account = row(10, gosh, &key);
        assert_eq!(
            wallet(&packages(), &gosh, &key),
            <[u8; 64]>::try_from([wallet_account; 2].concat()).unwrap()
        );
        let in_gosh = |account: [u8; 32]| <[u8; 64]>::try_from([gosh, account].concat()).unwrap();
        assert_eq!(
            parameters(&packages(), &gosh),
            in_gosh(row(6, gosh, b"parameters"))
        );
        assert_eq!(
            code_store(&packages(), &gosh),
            in_gosh(row(3, gosh, b"code_store"))
        );
        assert_eq!(
            verifier(&packages(), &gosh, "snp"),
            Some(in_gosh(row(8, gosh, b"tee.verifier.snp")))
        );
        assert_eq!(
            verifier(&packages(), &gosh, "tdx"),
            Some(in_gosh(row(9, gosh, b"tee.verifier.tdx")))
        );
        assert_eq!(verifier(&packages(), &gosh, "nitro"), None);
    }
}

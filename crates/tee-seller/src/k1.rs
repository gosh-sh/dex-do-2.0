//! The addresses of the market's contracts (`TEE_Market.md` K1).

pub use tee_market_api::k1::PackageIds;
#[cfg(test)]
use tee_market_api::k1::{shared_from_init, IDS_LEN};

/// The index of each package in [`PackageIds`].
const BOOK: usize = 0;
const CODE_STORE: usize = 2;
const PARAMETERS: usize = 5;
const VERIFIER_NITRO: usize = 6;
const VERIFIER_SNP: usize = 7;
const VERIFIER_TDX: usize = 8;

/// The salt of the book of a canonical model and of the pricing method `flags` (N2).
pub fn book_salt(model: &str, flags: u64) -> Vec<u8> {
    [&b"market.book"[..], model.as_bytes(), &flags.to_be_bytes()].concat()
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

/// The book of a canonical model and of the pricing method `flags`, in the network of the GOSH DApp `gosh`. Its DApp id is
/// its account id.
pub fn book(packages: &PackageIds, gosh: &[u8; 32], model: &str, flags: u64) -> [u8; 64] {
    own_dapp(account(packages, BOOK, gosh, &book_salt(model, flags)))
}

/// K1: the stable deployment identity selects the Wallet.
pub fn wallet(packages: &PackageIds, gosh: &[u8; 32], id: &[u8; 32]) -> [u8; 64] {
    let shared = tee_market_api::k1::shared_from_init(gosh, packages.as_ref())
        .expect("validated market packages");
    tee_market_api::k1::wallet(&shared, id).0
}

/// The parameters contract.
pub fn parameters(packages: &PackageIds, gosh: &[u8; 32]) -> [u8; 64] {
    gosh_dapp(gosh, b"parameters", packages, PARAMETERS)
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
        let packages: Vec<u8> = (1..=11).flat_map(|id| [id; 32]).collect();
        PackageIds::fresh(packages.try_into().unwrap())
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
        let address = book(&packages(), &[0x0a; 32], "canonical", 0);
        let account = row(1, [0x0a; 32], &book_salt("canonical", 0));
        assert_eq!(address, own_dapp(account));
    }

    #[test]
    fn malformed_package_vectors_are_rejected() {
        assert!(PackageIds::from_hex(&hex::encode([7; 320])).is_none());
        let mut old = vec![7; 352];
        old.extend_from_slice(b"ROOt");
        old.extend_from_slice(&[0x64; 32]);
        assert!(PackageIds::from_hex(&hex::encode(old)).is_none());
        assert_eq!(
            PackageIds::from_hex(&hex::encode(packages().as_ref())),
            Some(packages())
        );
    }

    #[test]
    fn retained_root_is_part_of_the_network_init() {
        let gosh = [8; 32];
        let mut init = packages().as_ref().to_vec();
        init.extend_from_slice(b"ROOT");
        init.extend_from_slice(&[42; 32]);
        let mut zero = init.clone();
        zero[IDS_LEN + 4..].fill(0);
        assert!(PackageIds::from_hex(&hex::encode(zero)).is_none());
        let pinned = PackageIds::from_hex(&hex::encode(&init)).unwrap();
        assert_eq!(pinned.as_ref(), init);
        let market = shared_from_init(&gosh, pinned.as_ref()).unwrap();
        assert_eq!(
            tee_market_api::k1::mining_root(&market).account_id(),
            [42; 32]
        );
        let key = [9; 32];
        assert_eq!(
            wallet(&pinned, &gosh, &key),
            tee_market_api::k1::wallet(&market, &key).0
        );
        assert_ne!(
            wallet(&pinned, &gosh, &key),
            wallet(&packages(), &gosh, &key)
        );
    }

    /// K1: a wallet is in its own DApp with its ID as the salt; the parameters contract, the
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

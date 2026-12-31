//! K1 identities.
//!
//! `gosh` is the GOSH multisig's account id and the GOSH DApp's id. `ids` is
//! the eleven market package ids as 352 raw bytes (ABI `fixed_bytes`), in
//! the order of `package_ids`. Init data and owner ids:
//!
//! | contract | DApp | owner | salt | init |
//! |---|---|---|---|---|
//! | code store, verifiers, parameters, mining root | GOSH | `gosh` | its name, `tee.verifier.<platform>` | `ids` |
//! | mamaboard catalog | GOSH | `gosh` | `mamaboard_catalog` | `ids` |
//! | order contract | GOSH | the module operator's account id | `miner.order` | `ids` |
//! | book | its own | `gosh` | `market.book ‖ model_name ‖ u64be(flags)` | `ids` |
//! | wallet | its own | `gosh` | the key | `ids` |
//! | Boosts | its wallet's | the wallet's account id | `market.boosts` | the mining root and mamaboard catalog addresses, 128 bytes |
//! | stream | its book's | the book's account id | `u64le(counter)` | the terms including the provider id |
//! | mining-vote | GOSH | the mining root's account id | `u64le(proposal id)` | proposal terms and market package IDs |
//!
//! A parent's source holds its child's code hashes as literals (the
//! stream's in the book, Boosts' in the wallet, and mining-vote's in the root), the same
//! on every network. There is no network constant: W3 compares a binding's
//! `network` with `gosh`.

use alloc::vec::Vec;

use crate::blake3;
use crate::{
    platform, Address, Encode, Hash, Ids, MiningVoteInit, ModelName, PublicKey, Shared, StreamCode,
    StreamTerms,
};

pub const CODE_STORE_SALT: &[u8] = b"code_store";
pub const PARAMETERS_SALT: &[u8] = b"parameters";
pub const ORDER_SALT: &[u8] = b"miner.order";
pub const MINING_ROOT_SALT: &[u8] = b"mining_root";
pub const CATALOG_SALT: &[u8] = b"mamaboard_catalog";
pub const BOOSTS_SALT: &[u8] = b"market.boosts";
pub const BOOK_SALT_PREFIX: &[u8] = b"market.book";
/// Local per-provider authority prototype; never part of the old Shared ID tuple.
pub const PROVIDER_ELIGIBILITY_SALT_PREFIX: &[u8] = b"mining.provider";
pub const IDS_LEN: usize = 11 * 32;
pub const CONFIGURED_INIT_LEN: usize = IDS_LEN + 4 + 32;

/// The salt of a verifier contract, `"tee.verifier." || platform name`, as
/// contracts/tee-verifier derives it.
pub fn verifier_salt(p: u8) -> Option<Vec<u8>> {
    let mut salt = b"tee.verifier.".to_vec();
    salt.extend_from_slice(platform::name(p)?);
    Some(salt)
}

/// The platform of a verifier salt, the inverse of `verifier_salt`.
pub fn verifier_platform(salt: &[u8]) -> Option<u8> {
    [platform::SNP, platform::TDX, platform::NITRO]
        .into_iter()
        .find(|p| verifier_salt(*p).as_deref() == Some(salt))
}

/// The Boosts' salt, the same for every wallet: the wallet is its DApp and
/// its owner.
pub fn boosts_salt() -> Vec<u8> {
    BOOSTS_SALT.to_vec()
}

/// Child Boosts constructor selector for the Wallet's immutable migration
/// choice. Fresh operational Wallet Init itself uses WALLET_INIT_MULTISIG.
pub fn wallet_deploy_method(migrate_boosts: bool) -> u64 {
    if migrate_boosts {
        crate::method::INIT_WITH_MIGRATION
    } else {
        0
    }
}

/// The deploy data of a child whose code hashes are constants of its
/// parent's code: `package_id = BLAKE3("AVM_CODE_PACKAGE" ‖ wasm_hash)` and
/// `selected_code_id = BLAKE3("AVM_CODE_SELECTION" ‖ package_id ‖ wasm_hash ‖
/// descriptor_hash)` (AVM runtime-limits.md, code-library.md), deploy method 0.
pub fn child_code(wasm_hash: &Hash, descriptor_hash: &Hash) -> StreamCode {
    let mut p = b"AVM_CODE_PACKAGE".to_vec();
    p.extend_from_slice(wasm_hash);
    selected_code(&blake3::hash(&p), wasm_hash, descriptor_hash)
}

pub use child_code_in_package as selected_code;

/// A 32-byte value from 64 hex digits at compile time: the child code
/// literals of a parent's source.
pub const fn hex32(text: &str) -> Hash {
    let b = text.as_bytes();
    assert!(b.len() == 64, "64 hex digits");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 64 {
        out[i / 2] = digit(b[i]) * 16 + digit(b[i + 1]);
        i += 2;
    }
    out
}

const fn digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("lowercase hex"),
    }
}

pub fn account_id(package_id: &Hash, owner_id: &Hash, salt: &[u8], init_data: &[u8]) -> Hash {
    account_id_from_init_hash(package_id, owner_id, salt, &blake3::hash(init_data))
}

pub fn account_id_from_init_hash(
    package_id: &Hash,
    owner_id: &Hash,
    salt: &[u8],
    init_hash: &Hash,
) -> Hash {
    let mut p = Vec::with_capacity(116 + salt.len());
    p.extend_from_slice(b"AVM_ACCOUNT_ID");
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(package_id);
    p.extend_from_slice(owner_id);
    p.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    p.extend_from_slice(salt);
    p.extend_from_slice(init_hash);
    blake3::hash(&p)
}

pub const DEPLOY_HEADER_BYTES: usize = 288;

pub fn deploy_envelope(
    code: &StreamCode,
    owner_id: &Hash,
    salt: &[u8],
    init_data: &[u8],
) -> Vec<u8> {
    let mut e = alloc::vec![0; DEPLOY_HEADER_BYTES];
    e[..4].copy_from_slice(b"ACDP");
    e[8..40].copy_from_slice(&code.selected_code_id);
    e[40..72].copy_from_slice(&code.package_id);
    e[72..104].copy_from_slice(&code.wasm_hash);
    e[104..136].copy_from_slice(&code.descriptor_hash);
    e[136..168].copy_from_slice(owner_id);
    e[168..200].copy_from_slice(&blake3::hash(init_data));
    e[266..268].copy_from_slice(&(salt.len() as u16).to_le_bytes());
    e[268..272].copy_from_slice(&(init_data.len() as u32).to_le_bytes());
    e.extend_from_slice(salt);
    e.extend_from_slice(init_data);
    e
}

/// The exact eleven-package constructor preimage.
pub fn ids_bytes(ids: &Ids) -> Vec<u8> {
    ids.to_bytes()
}

/// Decode the init data of a market with a mamaboard catalog.
pub fn ids_of(raw: &[u8]) -> Option<Ids> {
    (raw.len() == IDS_LEN)
        .then(|| crate::Decode::from_bytes(raw).ok())
        .flatten()
        .filter(|ids: &Ids| ids.packages.mamaboard_catalog != [0; 32])
}

pub fn shared(gosh: &Hash, ids: &Ids) -> Shared {
    shared_with_root(gosh, ids, &[0; 32])
}

pub fn shared_with_root(gosh: &Hash, ids: &Ids, root_account: &Hash) -> Shared {
    Shared {
        gosh: *gosh,
        ids: *ids,
        root_account: *root_account,
    }
}

/// The GOSH multisig, `{gosh, gosh}`: the first contract of the GOSH DApp.
pub fn multisig(s: &Shared) -> Address {
    Address::new(s.gosh, s.gosh)
}

/// The init data of every contract with `ids` as its init data.
pub fn shared_init(s: &Shared) -> Vec<u8> {
    let mut init = ids_bytes(&s.ids);
    if s.root_account != [0; 32] {
        init.extend_from_slice(b"ROOT");
        init.extend_from_slice(&s.root_account);
    }
    init
}

/// Read the exact shared constructor preimage; a zero suffix is noncanonical.
pub fn shared_from_init(gosh: &Hash, init: &[u8]) -> Option<Shared> {
    match init.len() {
        IDS_LEN => Some(shared(gosh, &ids_of(init)?)),
        CONFIGURED_INIT_LEN => {
            let root_account: Hash = init[IDS_LEN..].strip_prefix(b"ROOT")?.try_into().ok()?;
            if root_account == [0; 32] {
                return None;
            }
            Some(shared_with_root(
                gosh,
                &ids_of(&init[..IDS_LEN])?,
                &root_account,
            ))
        }
        _ => None,
    }
}

/// Checked K1 constructor bytes. Release signatures and address derivation cover the full slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageIds {
    bytes: [u8; CONFIGURED_INIT_LEN],
}

impl PackageIds {
    /// Construct a fresh tuple from fixed package ids.
    pub const fn fresh(ids: [u8; IDS_LEN]) -> Self {
        let mut bytes = [0; CONFIGURED_INIT_LEN];
        bytes.split_at_mut(IDS_LEN).0.copy_from_slice(&ids);
        Self { bytes }
    }

    /// Validate the complete constructor before accepting any release bytes.
    pub fn parse(init: &[u8]) -> Result<Self, crate::DecodeError> {
        shared_from_init(&[0; 32], init).ok_or(crate::DecodeError::Invalid)?;
        let mut bytes = [0; CONFIGURED_INIT_LEN];
        bytes[..init.len()].copy_from_slice(init);
        Ok(Self { bytes })
    }

    /// Read the lowercase network file field. The binary parser owns K1 validation.
    pub fn from_hex(text: &str) -> Option<Self> {
        let mut bytes = [0; CONFIGURED_INIT_LEN];
        let digit = |b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        let raw = bytes.get_mut(..pairs.len())?;
        for (byte, pair) in raw.iter_mut().zip(pairs) {
            *byte = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Self::parse(raw).ok()
    }

    pub fn as_slice(&self) -> &[u8] {
        self.as_ref()
    }
}

impl From<[u8; IDS_LEN]> for PackageIds {
    fn from(ids: [u8; IDS_LEN]) -> Self {
        Self::fresh(ids)
    }
}

impl TryFrom<&[u8]> for PackageIds {
    type Error = crate::DecodeError;

    fn try_from(init: &[u8]) -> Result<Self, Self::Error> {
        Self::parse(init)
    }
}

impl TryFrom<Vec<u8>> for PackageIds {
    type Error = crate::DecodeError;

    fn try_from(init: Vec<u8>) -> Result<Self, Self::Error> {
        Self::parse(&init)
    }
}

impl AsRef<[u8]> for PackageIds {
    fn as_ref(&self) -> &[u8] {
        if self.bytes[IDS_LEN] == 0 {
            &self.bytes[..IDS_LEN]
        } else {
            &self.bytes
        }
    }
}

impl core::ops::Deref for PackageIds {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

/// Root's constructor takes only the package IDs; reward settings are installed later.
pub fn root_init(s: &Shared) -> Vec<u8> {
    ids_bytes(&s.ids)
}

/// An account in the GOSH DApp owned by `owner` with init `ids`.
fn gosh_account(s: &Shared, package: &Hash, owner: &Hash, salt: &[u8]) -> Address {
    Address::new(s.gosh, account_id(package, owner, salt, &shared_init(s)))
}

pub fn code_store(s: &Shared) -> Address {
    gosh_account(s, &s.ids.packages.code_store, &s.gosh, CODE_STORE_SALT)
}

pub fn parameters(s: &Shared) -> Address {
    gosh_account(s, &s.ids.packages.parameters, &s.gosh, PARAMETERS_SALT)
}

/// Shared, multisig-owned NACKL reward root in the GOSH DApp.
pub fn mining_root(s: &Shared) -> Address {
    if s.root_account != [0; 32] {
        Address::new(s.gosh, s.root_account)
    } else {
        gosh_account(s, &s.ids.packages.mining_root, &s.gosh, MINING_ROOT_SALT)
    }
}

/// Local prototype: the immutable authority identity depends on the network
/// Root, configured authority package and exact provider hash, not a Book,
/// model, vote ID or admission/removal epoch. Re-admission reuses the address.
pub fn provider_eligibility_salt(provider: &Hash) -> Vec<u8> {
    let mut salt = PROVIDER_ELIGIBILITY_SALT_PREFIX.to_vec();
    salt.extend_from_slice(provider);
    salt
}

/// Canonical immutable init, exactly Root full address then provider hash.
pub fn provider_eligibility_init(root: &Address, provider: &Hash) -> Vec<u8> {
    let mut init = root.0.to_vec();
    init.extend_from_slice(provider);
    init
}

pub fn provider_eligibility(root: &Address, package: &Hash, provider: &Hash) -> Address {
    Address::new(
        root.dapp_id(),
        account_id(
            package,
            &root.account_id(),
            &provider_eligibility_salt(provider),
            &provider_eligibility_init(root, provider),
        ),
    )
}

/// An immutable proposal at the full address of its native internal deploy.
pub fn mining_vote(root: &Address, package: &Hash, id: u64, init: &MiningVoteInit) -> Address {
    Address::new(
        root.dapp_id(),
        account_id(
            package,
            &root.account_id(),
            &id.to_le_bytes(),
            &init.to_bytes(),
        ),
    )
}

/// Shared, multisig-owned mamaboard settings in the GOSH DApp.
pub fn mamaboard_catalog(s: &Shared) -> Address {
    gosh_account(s, &s.ids.packages.mamaboard_catalog, &s.gosh, CATALOG_SALT)
}

/// The order contract of the module operator with account id `operator`.
pub fn order_of(s: &Shared, operator: &Hash) -> Address {
    gosh_account(s, &s.ids.packages.order, operator, ORDER_SALT)
}

/// The GOSH multisig's own order contract (operator = `gosh`).
pub fn order(s: &Shared) -> Address {
    order_of(s, &s.gosh)
}

pub fn verifier(s: &Shared, p: u8) -> Option<Address> {
    let package = match p {
        platform::TDX => &s.ids.packages.tdx,
        platform::SNP => &s.ids.packages.snp,
        platform::NITRO => &s.ids.packages.nitro,
        _ => return None,
    };
    Some(gosh_account(s, package, &s.gosh, &verifier_salt(p)?))
}

/// A wallet: its own DApp, owner `gosh`, salt the stable Wallet identity,
/// init `ids`. The historical role4 identity was its public key.
pub fn wallet(s: &Shared, key: &PublicKey) -> Address {
    let account = account_id(&s.ids.packages.wallet, &s.gosh, key, &shared_init(s));
    Address::new(account, account)
}

pub fn book_salt(model: &ModelName, flags: u64) -> Vec<u8> {
    let mut salt = Vec::with_capacity(BOOK_SALT_PREFIX.len() + model.as_bytes().len() + 8);
    salt.extend_from_slice(BOOK_SALT_PREFIX);
    salt.extend_from_slice(model.as_bytes());
    salt.extend_from_slice(&flags.to_be_bytes());
    salt
}

/// The exact model name and flags of a Book salt. No alternate encodings.
pub fn book_of_salt(salt: &[u8]) -> Option<(ModelName, u64)> {
    let rest = salt.strip_prefix(BOOK_SALT_PREFIX)?;
    let name_len = rest.len().checked_sub(8)?;
    Some((
        ModelName::new(&rest[..name_len])?,
        u64::from_be_bytes(rest[name_len..].try_into().ok()?),
    ))
}

/// A book: its own DApp, owner `gosh`, init `ids`.
pub fn book(s: &Shared, model: &ModelName, flags: u64) -> Address {
    let account = account_id(
        &s.ids.packages.book,
        &s.gosh,
        &book_salt(model, flags),
        &shared_init(s),
    );
    Address::new(account, account)
}

/// The canonical Book address and external deploy envelope.
pub fn book_deploy(
    s: &Shared,
    book_code: &StreamCode,
    model: &ModelName,
    flags: u64,
) -> (Address, Vec<u8>) {
    let envelope = deploy_envelope(
        book_code,
        &s.gosh,
        &book_salt(model, flags),
        &shared_init(s),
    );
    (book(s, model, flags), envelope)
}

/// The Boosts' init data is the root address followed by the catalog address.
pub fn boosts_init(s: &Shared) -> Vec<u8> {
    let mut data = mining_root(s).0.to_vec();
    data.extend_from_slice(&mamaboard_catalog(s).0);
    data
}

/// A wallet's Boosts: the wallet's DApp, owner the wallet's account id.
pub fn boosts(s: &Shared, wallet: &Address) -> Address {
    Address::new(
        wallet.dapp_id(),
        account_id(
            &s.ids.packages.boosts,
            &wallet.account_id(),
            BOOSTS_SALT,
            &boosts_init(s),
        ),
    )
}

/// The stream's init data: its S1 terms including the provider id.
pub fn stream_init(terms: &StreamTerms) -> Vec<u8> {
    terms.to_bytes()
}

/// A stream: its book's DApp, owner the book's account id, salt the counter;
/// `stream_package` is the package of the stream code the book deploys.
pub fn stream(book: &Address, stream_package: &Hash, counter: u64, terms: &StreamTerms) -> Address {
    Address::new(
        book.dapp_id(),
        account_id(
            stream_package,
            &book.account_id(),
            &counter.to_le_bytes(),
            &stream_init(terms),
        ),
    )
}

/// The market packages by name, in the order of `ids`.
pub fn package_ids(ids: &Ids) -> [(&'static str, Hash); 11] {
    let p = &ids.packages;
    [
        ("book", p.book),
        ("boosts", p.boosts),
        ("code_store", p.code_store),
        ("miner_order", p.order),
        ("mining_root", p.mining_root),
        ("parameters", p.parameters),
        ("tee_verifier_nitro", p.nitro),
        ("tee_verifier_snp", p.snp),
        ("tee_verifier_tdx", p.tdx),
        ("wallet", p.wallet),
        ("mamaboard_catalog", p.mamaboard_catalog),
    ]
}

pub fn abi_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 4);
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(raw);
    out
}

pub fn hex(raw: &[u8], out: &mut Vec<u8>) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in raw {
        out.push(DIGITS[usize::from(b >> 4)]);
        out.push(DIGITS[usize::from(b & 15)]);
    }
}

/// The shared contracts a book tops up (B10).
pub fn shared_contracts(s: &Shared) -> [Address; 6] {
    [
        verifier(s, platform::SNP).unwrap_or(Address([0; 64])),
        verifier(s, platform::TDX).unwrap_or(Address([0; 64])),
        verifier(s, platform::NITRO).unwrap_or(Address([0; 64])),
        code_store(s),
        mining_root(s),
        parameters(s),
    ]
}

/// Select pinned child code within an existing immutable package. K1 keeps
/// the package (and its addresses) while a later code version changes the
/// selected id. The runtime verifies that the exact selection is published
/// in that package; callers must use their authenticated configured package.
pub fn child_code_in_package(
    package_id: &Hash,
    wasm_hash: &Hash,
    descriptor_hash: &Hash,
) -> StreamCode {
    let mut s = b"AVM_CODE_SELECTION".to_vec();
    s.extend_from_slice(package_id);
    s.extend_from_slice(wasm_hash);
    s.extend_from_slice(descriptor_hash);
    StreamCode {
        selected_code_id: blake3::hash(&s),
        package_id: *package_id,
        wasm_hash: *wasm_hash,
        descriptor_hash: *descriptor_hash,
        deploy_method: 0,
    }
}

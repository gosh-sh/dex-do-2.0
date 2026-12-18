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
//! | book | its own | `gosh` | `market.book ‖ model_hash ‖ u64be(flags)` | `ids` |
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
    platform, Address, Encode, Hash, Ids, MiningVoteInit, PublicKey, Shared, StreamCode,
    StreamTerms,
};

pub const CODE_STORE_SALT: &[u8] = b"code_store";
pub const PARAMETERS_SALT: &[u8] = b"parameters";
pub const ORDER_SALT: &[u8] = b"miner.order";
pub const MINING_ROOT_SALT: &[u8] = b"mining_root";
pub const CATALOG_SALT: &[u8] = b"mamaboard_catalog";
pub const BOOSTS_SALT: &[u8] = b"market.boosts";
pub const BOOK_SALT_PREFIX: &[u8] = b"market.book";
pub const LEGACY_IDS_LEN: usize = 10 * 32;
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

/// The native deploy flag selects Init. Its signed method selects the Wallet
/// and Boosts construction mode without changing either K1 address.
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
    let package_id = blake3::hash(&p);
    let mut s = b"AVM_CODE_SELECTION".to_vec();
    s.extend_from_slice(&package_id);
    s.extend_from_slice(wasm_hash);
    s.extend_from_slice(descriptor_hash);
    StreamCode {
        selected_code_id: blake3::hash(&s),
        package_id,
        wasm_hash: *wasm_hash,
        descriptor_hash: *descriptor_hash,
        deploy_method: 0,
    }
}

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

/// Preserve the original deploy preimage when deriving addresses from decoded
/// legacy state.
pub fn ids_bytes(ids: &Ids) -> Vec<u8> {
    let mut raw = ids.to_bytes();
    if ids.packages.mamaboard_catalog == [0; 32] {
        raw.truncate(LEGACY_IDS_LEN);
    }
    raw
}

/// Decode the init data of a market with a mamaboard catalog.
pub fn ids_of(raw: &[u8]) -> Option<Ids> {
    (raw.len() == IDS_LEN)
        .then(|| crate::Decode::from_bytes(raw).ok())
        .flatten()
        .filter(|ids: &Ids| ids.packages.mamaboard_catalog != [0; 32])
}

/// Recover the package ids from state created before the catalog existed.
pub fn legacy_ids_of(raw: &[u8]) -> Option<Ids> {
    if raw.len() != LEGACY_IDS_LEN {
        return None;
    }
    let mut padded = [0; IDS_LEN];
    padded[..LEGACY_IDS_LEN].copy_from_slice(raw);
    crate::Decode::from_bytes(&padded).ok()
}

pub fn shared(gosh: &Hash, ids: &Ids) -> Shared {
    Shared {
        root_account: [0; 32],
        gosh: *gosh,
        ids: *ids,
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

/// Read the full shared constructor preimage, including historical tuples.
pub fn shared_from_init(gosh: &Hash, init: &[u8]) -> Option<Shared> {
    let (ids, root_account) = match init.len() {
        LEGACY_IDS_LEN => (legacy_ids_of(init)?, [0; 32]),
        IDS_LEN => (ids_of(init)?, [0; 32]),
        CONFIGURED_INIT_LEN => {
            let root_account: Hash = init[IDS_LEN..].strip_prefix(b"ROOT")?.try_into().ok()?;
            if root_account == [0; 32] {
                return None;
            }
            (ids_of(&init[..IDS_LEN])?, root_account)
        }
        _ => return None,
    };
    Some(Shared {
        gosh: *gosh,
        ids,
        root_account,
    })
}

/// Root's constructor parameters are in its native deploy preimage. Its own
/// address is not included recursively; the resulting account is shared with
/// consumers as explicit metadata.
pub fn root_init(s: &Shared, params: Option<&crate::RootStart>) -> Vec<u8> {
    let mut init = ids_bytes(&s.ids);
    if let Some(params) = params {
        init.extend_from_slice(b"REWD");
        params.encode(&mut init);
    }
    init
}
pub fn root_shared(gosh: &Hash, ids: &Ids, params: Option<&crate::RootStart>) -> Shared {
    let mut shared = shared(gosh, ids);
    if params.is_some() {
        shared.root_account = account_id(
            &ids.packages.mining_root,
            gosh,
            MINING_ROOT_SALT,
            &root_init(&shared, params),
        );
    }
    shared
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

/// A wallet: its own DApp, owner `gosh`, salt the key, init `ids`.
pub fn wallet(s: &Shared, key: &PublicKey) -> Address {
    let account = account_id(&s.ids.packages.wallet, &s.gosh, key, &shared_init(s));
    Address::new(account, account)
}

pub fn book_salt(model_hash: &Hash, flags: u64) -> Vec<u8> {
    let mut salt = Vec::with_capacity(BOOK_SALT_PREFIX.len() + model_hash.len() + 8);
    salt.extend_from_slice(BOOK_SALT_PREFIX);
    salt.extend_from_slice(model_hash);
    salt.extend_from_slice(&flags.to_be_bytes());
    salt
}

/// `model_hash` and `flags` of a book's salt.
pub fn book_of_salt(salt: &[u8]) -> Option<(Hash, u64)> {
    let rest = salt.strip_prefix(BOOK_SALT_PREFIX)?;
    if rest.len() != 40 {
        return None;
    }
    Some((
        rest[..32].try_into().ok()?,
        u64::from_be_bytes(rest[32..].try_into().ok()?),
    ))
}

/// A book: its own DApp, owner `gosh`, init `ids`.
pub fn book(s: &Shared, model_hash: &Hash, flags: u64) -> Address {
    let account = account_id(
        &s.ids.packages.book,
        &s.gosh,
        &book_salt(model_hash, flags),
        &shared_init(s),
    );
    Address::new(account, account)
}

/// The address and external deploy envelope of a book. `book_code` is the
/// published book code the seller program deploys.
pub fn book_deploy(
    s: &Shared,
    book_code: &StreamCode,
    model_hash: &Hash,
    flags: u64,
) -> (Address, Vec<u8>) {
    let envelope = deploy_envelope(
        book_code,
        &s.gosh,
        &book_salt(model_hash, flags),
        &shared_init(s),
    );
    (book(s, model_hash, flags), envelope)
}

/// The Boosts' init data is the root address followed by the catalog address.
/// Legacy wallets derive their Boosts from the root address alone.
pub fn boosts_init(s: &Shared) -> Vec<u8> {
    let mut data = mining_root(s).0.to_vec();
    if s.ids.packages.mamaboard_catalog != [0; 32] {
        data.extend_from_slice(&mamaboard_catalog(s).0);
    }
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

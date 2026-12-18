//! Reads K1 init data: `ids`, the eleven package ids as 352 raw bytes, and the
//! deploy's own `owner_id`, salt and DApp (tee_market_api::k1).

use tee_market_api::{k1, Hash, Ids, Shared};

/// Decode the catalog-bearing K1 init data.
pub fn ids(init: &[u8]) -> Option<Ids> {
    k1::ids_of(init)
}

/// `Shared` of a contract whose init data is `ids` and whose `gosh` is
/// `gosh` (its owner id, or its DApp id in the GOSH DApp).
pub fn shared(init: &[u8], gosh: Hash) -> Option<Shared> {
    let (raw, root_account) =
        if init.len() == k1::IDS_LEN + 36 && &init[k1::IDS_LEN..k1::IDS_LEN + 4] == b"ROOT" {
            (
                &init[..k1::IDS_LEN],
                init[k1::IDS_LEN + 4..].try_into().ok()?,
            )
        } else {
            (init, [0; 32])
        };
    let mut shared = k1::shared(&gosh, &ids(raw)?);
    shared.root_account = root_account;
    Some(shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tee_market_api::Packages;

    #[test]
    fn ids_are_exactly_352_raw_bytes() {
        let p = Packages {
            book: [1; 32],
            boosts: [2; 32],
            code_store: [3; 32],
            order: [4; 32],
            mining_root: [5; 32],
            parameters: [6; 32],
            nitro: [7; 32],
            snp: [8; 32],
            tdx: [9; 32],
            wallet: [10; 32],
            mamaboard_catalog: [11; 32],
        };
        let raw = k1::ids_bytes(&Ids { packages: p });
        assert_eq!(raw.len(), 352);
        assert_eq!(&raw[..32], &[1; 32]);
        assert_eq!(&raw[288..320], &[10; 32]);
        assert_eq!(&raw[320..], &[11; 32]);
        assert_eq!(ids(&raw), Some(Ids { packages: p }));
        assert_eq!(ids(&raw[1..]), None);
        let mut longer = raw.clone();
        longer.push(0);
        assert_eq!(ids(&longer), None);
        assert_eq!(shared(&raw, [0x11; 32]).unwrap().gosh, [0x11; 32]);
    }
}

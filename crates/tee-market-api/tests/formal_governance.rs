//! Formal subclause cases MK-12.184.04.B02, MK-11.184.06.P01, MK-11.184.07.P06
//! and MK-06.184.08.P02 of the test specification (section 5.1). Expected
//! values are fixed data and byte layouts written from the approved text
//! (Vote section 4, GOV-03, TEE_Boosts_Migration.md, Market W1), not a second
//! call of the code under test. MK-11.184.06.P01 is the exception: it checks
//! the GOV-05 relation between two parts of the code table, whose literal
//! prices `roundtrip.rs::series_iv_catalog_matches_v18_prices_chances_and_rollbacks`
//! pins.
use tee_market_api::mamaboard::PRICES;
use tee_market_api::migration::{
    ownership_message, BoostsMigrationData, SignedBoostsMigration, TvmAccount,
    BOOSTS_MIGRATION_RENT_BYTES,
};
use tee_market_api::{proposal_acceptance, Address, Encode};

const MAX: u128 = u128::MAX;

/// (T, Y, N) and the expected checked result.
type Vote = ((u128, u128, u128), Option<(bool, u128)>);

/// MK-12.184.04.B02, GOV-03: T_effective = max(T, Y+N); accepted iff
/// T_effective > 0, Y > N and 10Y >= T_effective + 8N; every operand checked.
#[test]
fn mk12_184_04_b02_soft_majority_boundaries_and_checked_overflow() {
    let cases: [Vote; 14] = [
        // Zero turnout and zero population: synthetic arithmetic control.
        ((0, 0, 0), Some((false, 0))),
        // Tie fails even far above the threshold.
        ((0, 5, 5), Some((false, 10))),
        // Equality 10Y = T + 8N passes, one below fails (N = 0 and N > 0).
        ((100, 10, 0), Some((true, 100))),
        ((100, 9, 0), Some((false, 100))),
        ((100, 14, 5), Some((true, 100))),
        ((100, 13, 5), Some((false, 100))),
        // T < Y + N: the effective total is the turnout.
        ((10, 20, 5), Some((true, 25))),
        ((10, 6, 6), Some((false, 12))),
        // Largest exact fit: 10Y = T with Y = floor(MAX / 10); T one larger fails.
        ((MAX / 10 * 10, MAX / 10, 0), Some((true, MAX / 10 * 10))),
        (
            (MAX / 10 * 10 + 1, MAX / 10, 0),
            Some((false, MAX / 10 * 10 + 1)),
        ),
        // Checked overflow of Y + N, 10Y, 8N and T_effective + 8N refuses.
        ((0, MAX, 1), None),
        ((0, MAX / 10 + 1, 0), None),
        ((0, 1, MAX / 8 + 1), None),
        ((MAX, 2, 1), None),
    ];
    for ((supply, yes, no), expected) in cases {
        assert_eq!(
            proposal_acceptance(supply, yes, no),
            expected,
            "T={supply} Y={yes} N={no}"
        );
    }
}

/// MK-11.184.06.P01, GOV-05 cross-check: each of the 24 later prices equals
/// its level 49-72 counterpart x 1771/100 exactly.
#[test]
fn mk11_184_06_p01_series_iv_prices_are_series_iii_times_1771_over_100() {
    assert_eq!(PRICES.len(), 96);
    for index in 0..24 {
        let earlier = PRICES[48 + index];
        assert_eq!(earlier * 1771 % 100, 0, "level {}", 49 + index);
        assert_eq!(
            PRICES[72 + index],
            earlier * 1771 / 100,
            "level {}",
            73 + index
        );
    }
}

fn data() -> BoostsMigrationData {
    let account = |workchain, id| TvmAccount {
        workchain,
        account_id: [id; 32],
    };
    BoostsMigrationData {
        source_network: [0x21; 32],
        multifactor: account(-1, 0x22),
        popit_game: account(0, 0x23),
        tvm_boost: account(i32::MAX, 0x24),
        source_state: [0x25; 32],
        database_revision: [0x26; 32],
        bridge_reference: [0x27; 32],
        level: 96,
        boost_count: 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
        required_nackl: MAX - 1,
    }
}

/// MK-11.184.07.P06: the signed record and ownership request bytes follow
/// TEE_Boosts_Migration.md field by field.
#[test]
fn mk11_184_07_p06_record_and_ownership_bytes_follow_the_canon_layout() {
    let root = Address::new([0x11; 32], [0x12; 32]);
    let wallet = Address::new([0x13; 32], [0x14; 32]);
    let boosts = Address::new([0x13; 32], [0x15; 32]);
    let signed = SignedBoostsMigration {
        wallet_key: [0x31; 32],
        wallet_package_id: [0x32; 32],
        wallet_init_hash: [0x33; 32],
        data: data(),
        signature: [0x5a; 64],
    };

    // wallet_key[32] || wallet_package_id[32] || wallet_init_hash[32]
    // || source_network[32] || multifactor[36] || popit_game[36] || tvm_boost[36]
    // || source_state[32] || database_revision[32] || bridge_reference[32]
    // || level:u8 || boost_count:u128le || required_nackl:u128le
    let mut record = Vec::new();
    for b in [0x31u8, 0x32, 0x33, 0x21] {
        record.extend_from_slice(&[b; 32]);
    }
    for (workchain, id) in [(-1i32, 0x22u8), (0, 0x23), (i32::MAX, 0x24)] {
        record.extend_from_slice(&workchain.to_le_bytes());
        record.extend_from_slice(&[id; 32]);
    }
    for b in [0x25u8, 0x26, 0x27] {
        record.extend_from_slice(&[b; 32]);
    }
    record.push(96);
    record.extend_from_slice(&0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128.to_le_bytes());
    record.extend_from_slice(&(MAX - 1).to_le_bytes());
    assert_eq!(record.len(), 365);

    // "tee.market/boosts-migration-record/v1" || NUL || root[64] || wallet[64] || boosts[64] || record
    let mut expected = b"tee.market/boosts-migration-record/v1".to_vec();
    expected.push(0);
    for (dapp, account) in [(0x11u8, 0x12u8), (0x13, 0x14), (0x13, 0x15)] {
        expected.extend_from_slice(&[dapp; 32]);
        expected.extend_from_slice(&[account; 32]);
    }
    expected.extend_from_slice(&record);
    assert_eq!(signed.signing_bytes(root, wallet, boosts), expected);

    // boosts.migration_set: the 365 record bytes followed by the 64-byte signature.
    let mut body = record.clone();
    body.extend_from_slice(&[0x5a; 64]);
    assert_eq!(signed.to_bytes(), body);

    // "tee.market/tvm-boosts-migration/v1" || NUL || source_network[32]
    // || multifactor[36] || root[64] || wallet[64] || boosts[64] || challenge[32]
    let mut ownership = b"tee.market/tvm-boosts-migration/v1".to_vec();
    ownership.push(0);
    ownership.extend_from_slice(&[0x21; 32]);
    ownership.extend_from_slice(&(-1i32).to_le_bytes());
    ownership.extend_from_slice(&[0x22; 32]);
    for (dapp, account) in [(0x11u8, 0x12u8), (0x13, 0x14), (0x13, 0x15)] {
        ownership.extend_from_slice(&[dapp; 32]);
        ownership.extend_from_slice(&[account; 32]);
    }
    ownership.extend_from_slice(&[0x41; 32]);
    assert_eq!(
        ownership_message(
            &[0x21; 32],
            &data().multifactor,
            root,
            wallet,
            boosts,
            &[0x41; 32]
        ),
        ownership
    );

    // Native funding: exactly 306 additional storage bytes in every opted-in phase.
    assert_eq!(BOOSTS_MIGRATION_RENT_BYTES, 306);
}

/// MK-06.184.08.P02, Market W1: Wallet Init sends one native deploy to its
/// canonical Boosts with the child value and funds its one paid route, so
/// `WALLET_BOOSTS_FUNDING` = `BOOSTS_DEPLOY_FUNDING + MINING_ROUTE` =
/// 5,000,100,011 base units; there is no self-message and no callback unit.
#[test]
fn mk06_184_08_p02_wallet_init_funding_follows_the_fixed_constants() {
    use tee_market_api::{
        BOOSTS_DEPLOY_FUNDING, CALLBACK_FEE, INIT_FEE, MINING_ROUTE, WALLET_BOOSTS_FUNDING,
    };
    // Canon literals: native Init fee 10, callback fee 1, paid route 100,001,
    // child value 5,000,000,010 leaving 5 SHELL (5,000,000,000) after Init.
    assert_eq!(INIT_FEE, 10);
    assert_eq!(CALLBACK_FEE, 1);
    assert_eq!(MINING_ROUTE, 100_001);
    assert_eq!(BOOSTS_DEPLOY_FUNDING, 5_000_000_010);
    assert_eq!(WALLET_BOOSTS_FUNDING, 5_000_000_010 + 100_001);
    assert_eq!(WALLET_BOOSTS_FUNDING, 5_000_100_011);
}

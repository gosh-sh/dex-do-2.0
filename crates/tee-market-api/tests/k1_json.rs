//! K1 addresses against an independent reference of the AVM account formula.

use tee_market_api::{k1, platform, Address, Encode, Ids, Packages, Prices, Seller, StreamTerms};

/// The AVM account formula, independent of `k1`.
fn account(package: [u8; 32], owner: [u8; 32], salt: &[u8], init: &[u8]) -> [u8; 32] {
    let mut p = b"AVM_ACCOUNT_ID".to_vec();
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&package);
    p.extend_from_slice(&owner);
    p.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    p.extend_from_slice(salt);
    p.extend_from_slice(blake3::hash(init).as_bytes());
    *blake3::hash(&p).as_bytes()
}

/// Example with the catalog appended as the eleventh package.
fn example_ids() -> Ids {
    let id = |n: u8| [n; 32];
    Ids {
        packages: Packages {
            book: id(1),
            boosts: id(2),
            code_store: id(3),
            order: id(4),
            mining_root: id(5),
            parameters: id(6),
            nitro: id(7),
            snp: id(8),
            tdx: id(9),
            wallet: id(10),
            mamaboard_catalog: id(11),
        },
    }
}

fn hex(raw: [u8; 32]) -> String {
    hex::encode(raw)
}

/// The K1 worked example: `gosh` `11` × 32, the ids above, key
/// `22` × 32, `model_hash` `33` × 32, flags 0, operator `44` × 32.
#[test]
fn legacy_k1_worked_example() {
    let gosh = [0x11; 32];
    let mut raw = Vec::new();
    for n in 1..=10u8 {
        raw.extend_from_slice(&[n; 32]);
    }
    let ids = k1::legacy_ids_of(&raw).unwrap();
    assert_eq!(k1::ids_bytes(&ids), raw);
    assert_eq!(k1::ids_of(&raw), None);
    assert_eq!(k1::ids_of(&ids.to_bytes()), None);
    assert_eq!(
        hex::encode(blake3::hash(&raw).as_bytes()),
        "aabe1a34e81da5195d786d6e502875444d8fd538376e482d3c9dbf7a2c2a2bce"
    );
    let s = k1::shared(&gosh, &ids);
    let key = [0x22; 32];
    let wallet = k1::wallet(&s, &key);
    assert_eq!(k1::boosts_init(&s), k1::mining_root(&s).0);
    let cases = [
        (
            "code store",
            k1::code_store(&s),
            "e24966bc42b213428ba3bf04f6ec0e8c14024c89b85ccf5427156a70219f285c",
        ),
        (
            "SNP verifier",
            k1::verifier(&s, platform::SNP).unwrap(),
            "dce49a57266b715d3227e9f41523ce43751b918d1452c17717dd75f6b03c14ef",
        ),
        (
            "parameters",
            k1::parameters(&s),
            "9260463ae301d33eb0f67f31c566b945592e857f8e85c4ccf45e2ef343fb8f0a",
        ),
        (
            "mining_root",
            k1::mining_root(&s),
            "ab22d1cc60f5580dc3224f0628687d47b0cc9c6e525e5eaeaa1f59439076fbdd",
        ),
        (
            "order contract of the operator",
            k1::order_of(&s, &[0x44; 32]),
            "fe7781bd2e41e271796aa5da6ac2e938857abe1e9ca2671f5547f1ead790c732",
        ),
        (
            "book",
            k1::book(&s, &[0x33; 32], 0),
            "b20ec31a27c1849fbbcdc1d5700a1dca63eba97dd016532ed94a2677ae05c23b",
        ),
        (
            "wallet",
            wallet,
            "f50ce9b7a2cddb31961621a63a9ac9e3bb37b9d7a87d66de88a7ffd74fd0f1ed",
        ),
        (
            "Boosts of that wallet",
            k1::boosts(&s, &wallet),
            "d088cd5a0b1002cccc472cc5424ddce9a9c253089c5b225d8ec7e6e5a5bebb8e",
        ),
    ];
    for (name, at, id) in cases {
        assert_eq!(hex(at.account_id()), id, "{name}");
    }
    // DApps: the GOSH contracts in `gosh`, book and wallet their own, the
    // Boosts the wallet's.
    for (name, at, _) in &cases[..5] {
        assert_eq!(at.dapp_id(), gosh, "{name}");
    }
    for (name, at, _) in &cases[5..7] {
        assert_eq!(at.dapp_id(), at.account_id(), "{name}");
    }
    assert_eq!(cases[7].1.dapp_id(), wallet.account_id());
}

fn terms() -> StreamTerms {
    StreamTerms {
        model_hash: [4; 32],
        buyer_wallet: Address([5; 64]),
        buyer_pubkey: [7; 32],
        buyer_box_pubkey: [8; 32],
        seller: Seller {
            wallet: Address([1; 64]),
            miner_pubkey: [3; 32],
            tls_spki_sha256: [4; 32],
            prices: Prices {
                input: 1,
                cached: 2,
                output: 3,
            },
            context_length: 4096,
            provider: b"openrouter".to_vec(),
        },
        closing_s: 60,
        stream_idle_s: 70,
        commission_bp: 90,
        deal_money: 100,
        handover_backing: 100,
        covered: None,
        protected: None,
    }
}

/// Line 3: every row of the table against the reference formula.
#[test]
fn every_k1_address_follows_the_table() {
    let gosh = [0x55; 32];
    let ids = example_ids();
    let s = k1::shared(&gosh, &ids);
    let raw = k1::ids_bytes(&ids);
    let ordered_ids: Vec<u8> = (1..=11).flat_map(|id| [id; 32]).collect();
    assert_eq!(raw, ordered_ids);
    assert_eq!(k1::ids_of(&raw), Some(ids));
    let p = ids.packages;
    let in_gosh =
        |package, owner, salt: &[u8]| Address::new(gosh, account(package, owner, salt, &raw));
    assert_eq!(
        k1::code_store(&s),
        in_gosh(p.code_store, gosh, b"code_store")
    );
    assert_eq!(
        k1::parameters(&s),
        in_gosh(p.parameters, gosh, b"parameters")
    );
    assert_eq!(
        k1::mining_root(&s),
        in_gosh(p.mining_root, gosh, b"mining_root")
    );
    let catalog = in_gosh(p.mamaboard_catalog, gosh, b"mamaboard_catalog");
    assert_eq!(k1::mamaboard_catalog(&s), catalog);
    assert_eq!(k1::order(&s), in_gosh(p.order, gosh, b"miner.order"));
    assert_eq!(
        k1::order_of(&s, &[0x44; 32]),
        in_gosh(p.order, [0x44; 32], b"miner.order")
    );
    for (name, pl, package) in [
        ("snp", platform::SNP, p.snp),
        ("tdx", platform::TDX, p.tdx),
        ("nitro", platform::NITRO, p.nitro),
    ] {
        let salt = format!("tee.verifier.{name}");
        assert_eq!(
            k1::verifier(&s, pl),
            Some(in_gosh(package, gosh, salt.as_bytes()))
        );
        assert_eq!(k1::verifier_platform(salt.as_bytes()), Some(pl));
    }
    assert_eq!(k1::multisig(&s), Address::new(gosh, gosh));
    let mut salt = b"market.book".to_vec();
    salt.extend_from_slice(&[0x33; 32]);
    salt.extend_from_slice(&7u64.to_be_bytes());
    let b = account(p.book, gosh, &salt, &raw);
    assert_eq!(k1::book(&s, &[0x33; 32], 7), Address::new(b, b));
    assert_eq!(k1::book_of_salt(&salt), Some(([0x33; 32], 7)));
    assert_eq!(k1::book_of_salt(&salt[1..]), None);
    let w = account(p.wallet, gosh, &[0x22; 32], &raw);
    let wallet = Address::new(w, w);
    assert_eq!(k1::wallet(&s, &[0x22; 32]), wallet);
    let root = k1::mining_root(&s);
    let boosts_init = [root.0, catalog.0].concat();
    assert_eq!(k1::boosts_init(&s), boosts_init);
    assert_eq!(
        k1::boosts(&s, &wallet),
        Address::new(w, account(p.boosts, w, b"market.boosts", &boosts_init))
    );
    let t = terms();
    let t_raw = t.to_bytes();
    assert_eq!(
        t_raw.len(),
        361 + t.seller.provider.len(),
        "the terms of line 9"
    );
    assert_eq!(k1::stream_init(&t), t_raw);
    let book = Address::new(b, b);
    assert_eq!(
        k1::stream(&book, &[0x51; 32], 3, &t),
        Address::new(b, account([0x51; 32], b, &3u64.to_le_bytes(), &t_raw))
    );
    // A child's code follows from its two hashes (AVM code-library.md).
    let c = k1::child_code(&[1; 32], &[2; 32]);
    let mut pk = b"AVM_CODE_PACKAGE".to_vec();
    pk.extend_from_slice(&[1; 32]);
    assert_eq!(c.package_id, *blake3::hash(&pk).as_bytes());
    let mut sel = b"AVM_CODE_SELECTION".to_vec();
    sel.extend_from_slice(&c.package_id);
    sel.extend_from_slice(&[1; 32]);
    sel.extend_from_slice(&[2; 32]);
    assert_eq!(c.selected_code_id, *blake3::hash(&sel).as_bytes());
    assert_eq!(c.deploy_method, 0);
    let names: Vec<_> = k1::package_ids(&ids).iter().map(|x| x.0).collect();
    assert_eq!(
        names,
        [
            "book",
            "boosts",
            "code_store",
            "miner_order",
            "mining_root",
            "parameters",
            "tee_verifier_nitro",
            "tee_verifier_snp",
            "tee_verifier_tdx",
            "wallet",
            "mamaboard_catalog"
        ]
    );
}

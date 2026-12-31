//! K1 addresses against an independent reference of the AVM account formula.

use tee_market_api::{
    k1, platform, Address, Encode, Ids, InitialBallot, MiningVoteInit, Packages, Prices, RateRow,
    Rates, Seller, StreamTerms,
};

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

/// K1 uses the eleven-package constructor or its exact retained-Root extension.
#[test]
fn k1_rejects_ten_ids_and_accepts_canonical_explicit_root() {
    let raw = example_ids().to_bytes();
    assert_eq!(raw.len(), 352);
    assert_eq!(k1::ids_of(&raw), Some(example_ids()));
    assert_eq!(k1::shared_from_init(&[0x11; 32], &raw[..320]), None);
    let mut configured = raw.clone();
    configured.extend_from_slice(b"ROOT");
    configured.extend_from_slice(&[0x64; 32]);
    assert_eq!(
        k1::shared_from_init(&[0x11; 32], &configured),
        Some(k1::shared_with_root(
            &[0x11; 32],
            &example_ids(),
            &[0x64; 32]
        ))
    );
    let shared = k1::shared(&[0x11; 32], &example_ids());
    assert_eq!(k1::shared_init(&shared), raw);
    assert_eq!(k1::boosts_init(&shared).len(), 128);
}

fn terms() -> StreamTerms {
    StreamTerms {
        model_hash: [4; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        buyer_wallet: Address([5; 64]),
        buyer_pubkey: [7; 32],
        buyer_box_pubkey: [8; 32],
        seller: Seller {
            wallet: Address([1; 64]),
            miner_pubkey: [3; 32],
            tls_spki_sha256: [4; 32],
            rates: Rates::from_chat(vec![RateRow {
                up_to: 4096,
                prices: Prices {
                    input: 3,
                    cached: 2,
                    write_short: 4,
                    write_long: 5,
                    output: 3,
                },
            }]),
            provider: b"openrouter".to_vec(),
        },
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
    salt.extend_from_slice(b"model");
    salt.extend_from_slice(&7u64.to_be_bytes());
    let b = account(p.book, gosh, &salt, &raw);
    assert_eq!(
        k1::book(&s, &tee_market_api::ModelName::new(b"model").unwrap(), 7),
        Address::new(b, b)
    );
    assert_eq!(
        k1::book_of_salt(&salt),
        Some((tee_market_api::ModelName::new(b"model").unwrap(), 7))
    );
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
        562 + t.seller.provider.len(),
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

/// Market §5.2: a proposal lives in the root's DApp, owned by the root's account id. Its salt is its
/// id in eight little-endian bytes. Its init data hold the package ids, the endpoint, the action, the
/// closing time and the first ballot, if there is one.
#[test]
fn a_proposal_address_follows_from_its_id_and_its_init_data() {
    let ids = example_ids();
    let gosh = [0x55; 32];
    let root = k1::mining_root(&k1::shared(&gosh, &ids));
    let endpoint = b"https://a.example/v1";
    let mut terms = MiningVoteInit {
        root_account: [0; 32],
        ids,
        endpoint: endpoint.to_vec(),
        action: 2,
        closes_at: 0x0a0b_0c0d,
        initial_ballot: None,
    };
    let mut without: Vec<u8> = (1..=11).flat_map(|id| [id; 32]).collect();
    without.extend([0; 32]);
    without.extend([20, 0, 0, 0]);
    without.extend(endpoint);
    without.extend([2, 0x0d, 0x0c, 0x0b, 0x0a, 0]);
    let mut with = without.clone();
    with.pop();
    with.extend([1, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
    with.extend([0x32; 32]);
    with.extend([1, 0x23, 0x22, 0x21]);
    with.extend([0; 13]);
    let ballot = InitialBallot {
        request_id: 0x1112_1314_1516_1718,
        wallet_key: [0x32; 32],
        choice: 1,
        amount: 0x0021_2223,
    };
    let package = [0x66; 32];
    for (first, init) in [(None, without), (Some(ballot), with)] {
        terms.initial_ballot = first;
        assert_eq!(terms.to_bytes(), init);
        let salt = [8, 7, 6, 5, 4, 3, 2, 1];
        assert_eq!(
            k1::mining_vote(&root, &package, 0x0102_0304_0506_0708, &terms),
            Address::new(gosh, account(package, root.account_id(), &salt, &init))
        );
    }
}

#[test]
fn book_salt_validates_model_name_and_binds_every_byte() {
    use tee_market_api::ModelName;
    for invalid in [
        b"".as_slice(),
        b"model name",
        b"model\0",
        b"\x80",
        &[b'x'; 129],
    ] {
        assert!(ModelName::new(invalid).is_none());
    }
    let max = ModelName::new(&[b'x'; 128]).unwrap();
    let salt = k1::book_salt(&max, 0);
    assert_eq!(salt.len(), 147);
    assert_eq!(k1::book_of_salt(&salt), Some((max, 0)));
    for s in ["model", "Model", "model/v1", "model/v2"] {
        let n = ModelName::new(s.as_bytes()).unwrap();
        let salt = k1::book_salt(&n, 0);
        assert_eq!(&salt[11..11 + s.len()], s.as_bytes());
        assert_eq!(k1::book_of_salt(&salt), Some((n, 0)));
    }
}

/// K1: compare each shared constructor against the same hand-written package vector.
/// Changing one package changes the init hash even for the other contracts.
#[test]
fn shared_addresses_use_the_entire_ordered_vector() {
    let ids = example_ids();
    let gosh = [0x55; 32];
    let raw: Vec<u8> = (1..=11).flat_map(|id| [id; 32]).collect();
    let original = k1::shared(&gosh, &ids);
    assert_eq!(k1::root_init(&original), raw);
    assert_eq!(k1::shared_init(&original), raw);
    let mut swapped = raw.clone();
    swapped[..64].rotate_left(32);
    let changed = k1::shared_from_init(&gosh, &swapped).unwrap();
    assert_eq!(k1::shared_init(&changed), swapped);
    let contracts = |s: &tee_market_api::Shared| {
        [
            k1::code_store(s),
            k1::parameters(s),
            k1::mining_root(s),
            k1::mamaboard_catalog(s),
            k1::order(s),
            k1::verifier(s, platform::TDX).unwrap(),
            k1::verifier(s, platform::SNP).unwrap(),
            k1::verifier(s, platform::NITRO).unwrap(),
        ]
    };
    for (a, b) in contracts(&original).into_iter().zip(contracts(&changed)) {
        assert_ne!(a, b);
    }
    assert_eq!(k1::order(&original).dapp_id(), gosh);
    let mut future: Vec<u8> = k1::package_ids(&ids)
        .into_iter()
        .flat_map(|(_, id)| id)
        .collect();
    future.extend_from_slice(&[12; 32]);
    assert!(k1::ids_of(&future).is_none());
    assert_eq!(&future[..352], raw);
    assert_eq!(k1::shared_from_init(&gosh, &future[..352]), Some(original));
    for init in [&raw, &swapped] {
        let s = k1::shared_from_init(&gosh, init).unwrap();
        for key in [[0x11; 32], [0x22; 32], [0x33; 32], [0x44; 32]] {
            let w = account([10; 32], gosh, &key, init);
            assert_eq!(k1::wallet(&s, &key), Address::new(w, w));
        }
        let operator = [0x88; 32];
        assert_eq!(
            k1::order_of(&s, &operator),
            Address::new(gosh, account([4; 32], operator, b"miner.order", init))
        );
    }
}

#[test]
fn the_book_salt_preserves_case_bounds_and_flag_order() {
    let short = b"market.bookA";
    for width in [0, 1, 7] {
        let salt = [short.as_slice(), &[0; 8][..width]].concat();
        assert!(k1::book_of_salt(&salt).is_none());
    }
    use tee_market_api::ModelName;
    let s = k1::shared(&[0x55; 32], &example_ids());
    let mut addresses = Vec::new();
    for raw in [b"A".as_slice(), b"a", &[b'x'; 128]] {
        let model = ModelName::new(raw).unwrap();
        let flags = 0x0102_0304_0506_0708;
        let salt = [b"market.book".as_slice(), raw, &[1, 2, 3, 4, 5, 6, 7, 8]].concat();
        assert_eq!(k1::book_salt(&model, flags), salt);
        let id = account([1; 32], s.gosh, &salt, &k1::ids_bytes(&s.ids));
        let book = k1::book(&s, &model, flags);
        assert_eq!(book, Address::new(id, id));
        assert!(!addresses.contains(&book));
        addresses.push(book);
    }
    for raw in [b"\x7f".as_slice(), &[b'x'; 129], b" "] {
        let salt = [b"market.book".as_slice(), raw, &[0; 8]].concat();
        assert!(k1::book_of_salt(&salt).is_none());
    }
}

/// K1: a configured root appends its id to the constructor vector.
/// K1 binds the Book to exactly the eleven package IDs.
#[test]
fn the_book_accepts_only_the_current_constructor_preimage() {
    let gosh = [0x61; 32];
    let ids = example_ids();
    let raw = k1::ids_bytes(&ids);
    let model = tee_market_api::ModelName::new(b"A").unwrap();
    let salt = [b"market.bookA".as_slice(), &[0; 8]].concat();
    let shared = k1::shared_from_init(&gosh, &raw).unwrap();
    assert_eq!(k1::shared_init(&shared), raw);
    assert_eq!(k1::root_init(&shared), raw);
    let id = account([1; 32], gosh, &salt, &raw);
    assert_eq!(k1::book(&shared, &model, 0), Address::new(id, id));
    let mut configured = raw.clone();
    configured.extend(b"ROOT");
    configured.extend([0x74; 32]);
    for end in [319, 320, 321, 351, 353, 387] {
        assert!(k1::shared_from_init(&gosh, &configured[..end]).is_none());
    }
    let anchored = k1::shared_from_init(&gosh, &configured).unwrap();
    let id = account([1; 32], gosh, &salt, &configured);
    assert_eq!(k1::book(&anchored, &model, 0), Address::new(id, id));
}

#[test]
fn a_single_changed_code_byte_moves_the_book_and_its_envelope() {
    let mut wasm = [0x72; 32];
    let s = k1::shared(&[0x41; 32], &example_ids());
    let name = tee_market_api::ModelName::new(b"A").unwrap();
    let mut previous = None;
    for byte in [0x72, 0x73] {
        wasm[7] = byte;
        let code = k1::child_code(&wasm, &[0x75; 32]);
        let mut ids = s.ids;
        ids.packages.book = code.package_id;
        let release = k1::shared(&s.gosh, &ids);
        let (book, envelope) = k1::book_deploy(&release, &code, &name, 0);
        assert_eq!(&envelope[40..72], &code.package_id);
        let salt = b"market.bookA\0\0\0\0\0\0\0\0";
        let raw = k1::ids_bytes(&ids);
        let id = account(code.package_id, s.gosh, salt, &raw);
        assert_eq!(book, Address::new(id, id));
        // Keep owner, salt and data fixed when varying the package alone.
        let fixed = k1::account_id(&code.package_id, &s.gosh, salt, b"fixed");
        if let Some((old, first)) = previous {
            assert_ne!(old, book);
            assert_ne!(first, fixed);
        }
        previous = Some((book, fixed));
    }
}

/// K1: use the same release in two networks, then change each package separately.
/// Every shared service in an ordinary release commits to every entry.
#[test]
fn each_service_binds_every_package_and_the_network_owner() {
    let ids = example_ids();
    let raw = k1::ids_bytes(&ids);
    let gosh = [0x51; 32];
    let original = k1::shared(&gosh, &ids);
    let services = |s: &tee_market_api::Shared| {
        let p = s.ids.packages;
        let init = k1::shared_init(s);
        let table = [
            (k1::code_store(s), p.code_store, "code_store"),
            (k1::parameters(s), p.parameters, "parameters"),
            (k1::mining_root(s), p.mining_root, "mining_root"),
            (k1::order(s), p.order, "miner.order"),
            (
                k1::mamaboard_catalog(s),
                p.mamaboard_catalog,
                "mamaboard_catalog",
            ),
            (
                k1::verifier(s, platform::TDX).unwrap(),
                p.tdx,
                "tee.verifier.tdx",
            ),
            (
                k1::verifier(s, platform::SNP).unwrap(),
                p.snp,
                "tee.verifier.snp",
            ),
            (
                k1::verifier(s, platform::NITRO).unwrap(),
                p.nitro,
                "tee.verifier.nitro",
            ),
        ];
        table.map(|(service, package, salt)| {
            let hash = account(package, s.gosh, salt.as_bytes(), &init);
            assert_eq!(service, Address::new(s.gosh, hash));
            service.account_id()
        })
    };
    let expected = services(&original);
    for index in 0..=11 {
        let mut bytes = raw.clone();
        let mut owner = gosh;
        if index == 11 {
            owner[0] ^= 1;
        } else {
            bytes[32 * index] ^= 1;
        }
        let other = k1::shared_from_init(&owner, &bytes).unwrap();
        for (old, new) in expected.into_iter().zip(services(&other)) {
            assert_ne!(old, new, "input {index}");
        }
    }
}

/// K1: keeping the same package and constructor under a different owner moves
/// the root and the child of a wallet. A foreign deploy cannot stand in for either.
#[test]
fn the_owner_of_the_root_and_of_the_boosts_is_part_of_each_address() {
    let ids = example_ids();
    let gosh = [0x81; 32];
    let s = k1::shared(&gosh, &ids);
    let bytes: Vec<u8> = (1..=11).flat_map(|id| [id; 32]).collect();
    let root = account([5; 32], gosh, b"mining_root", &bytes);
    let catalog = account([11; 32], gosh, b"mamaboard_catalog", &bytes);
    let foreign = [0x88; 32];
    assert_eq!(k1::mining_root(&s), Address::new(gosh, root));
    assert_ne!(root, account([5; 32], foreign, b"mining_root", &bytes));
    let members = [gosh, root, gosh, catalog].concat();
    assert_eq!(k1::boosts_init(&s), members);
    let wallet = k1::wallet(&s, &[0x41; 32]);
    let owner = wallet.account_id();
    let child = account([2; 32], owner, b"market.boosts", &members);
    assert_eq!(k1::boosts(&s, &wallet), Address::new(owner, child));
    assert_ne!(child, account([2; 32], foreign, b"market.boosts", &members));
    let alien = Address::new(foreign, owner);
    assert_eq!(k1::boosts(&s, &alien), Address::new(foreign, child));
}

/// G12: the operator owns its Order. A deploy by another operator with
/// the same constructor must not resolve to the order of the first one.
#[test]
fn an_order_of_a_second_operator_keeps_the_network_but_moves_account() {
    let mut ids = example_ids();
    let gosh = [0x11; 32];
    let operator = [0x44; 32];
    let mut stranger = operator;
    stranger[31] ^= 1;
    let mut prev = None;
    for package in [[4; 32], [0x45; 32]] {
        ids.packages.order = package;
        let s = k1::shared(&gosh, &ids);
        let init = k1::shared_init(&s);
        let at = |key| Address::new(gosh, account(package, key, b"miner.order", &init));
        let order = k1::order_of(&s, &operator);
        assert_eq!(order, at(operator));
        assert_eq!(k1::order_of(&s, &stranger), at(stranger));
        assert_ne!(order.account_id(), at(stranger).account_id());
        if let Some(old) = prev {
            assert_ne!(old, order);
        }
        prev = Some(order);
    }
}

/// Governance: the counter is little-endian. The predecessor, package,
/// endpoint, closing time and action each enter the constructor identity.
#[test]
fn the_owners_and_ballot_fields_separate_the_vote_addresses() {
    let ids = example_ids();
    let gosh = [0x55; 32];
    let root = k1::mining_root(&k1::shared(&gosh, &ids));
    let package = [0x66; 32];
    let mut previous = Vec::new();
    for field in 0..7 {
        let mut init = MiningVoteInit {
            root_account: [0; 32],
            ids,
            endpoint: b"https://a.example/v1".to_vec(),
            action: 2,
            closes_at: 500,
            initial_ballot: None,
        };
        let mut operator = root;
        let mut counter = 7u64;
        match field {
            1 => init.action = 1,
            2 => init.closes_at += 1,
            3 => init.endpoint[8] = b'b',
            4 => counter += 1,
            5 => operator = Address::new(gosh, [0x81; 32]),
            6 => init.root_account = [0x74; 32],
            _ => {}
        }
        let mut bytes = k1::ids_bytes(&ids);
        bytes.extend(init.root_account);
        bytes.extend(20u32.to_le_bytes());
        bytes.extend(&init.endpoint);
        bytes.push(init.action);
        bytes.extend(init.closes_at.to_le_bytes());
        bytes.push(0);
        let id = account(
            package,
            operator.account_id(),
            &counter.to_le_bytes(),
            &bytes,
        );
        let vote = k1::mining_vote(&operator, &package, counter, &init);
        assert_eq!(vote, Address::new(gosh, id));
        assert!(!previous.contains(&vote));
        previous.push(vote);
    }
}

#[test]
fn the_order_binds_the_complete_package_vector_and_root_anchor() {
    let ids = example_ids();
    let gosh = [0x61; 32];
    let plain = k1::shared(&gosh, &ids);
    let mut raw = k1::ids_bytes(&ids);
    for owner in [gosh, [0x62; 32]] {
        let id = account([4; 32], owner, b"miner.order", &raw);
        assert_eq!(k1::order_of(&plain, &owner), Address::new(gosh, id));
    }
    raw.extend(b"ROOT");
    raw.extend([0x92; 32]);
    let anchored = k1::shared_from_init(&gosh, &raw).unwrap();
    for owner in [gosh, [0x62; 32]] {
        let id = account([4; 32], owner, b"miner.order", &raw);
        assert_eq!(k1::order_of(&anchored, &owner), Address::new(gosh, id));
    }
    let passport = k1::shared_init(&plain);
    let mut without = passport;
    without[320..].fill(0);
    assert!(k1::shared_from_init(&gosh, &without).is_none());
}

#[test]
fn one_local_provider_authority_identity_is_independent_of_book_or_vote() {
    use tee_market_api::{k1, Address};
    let root = Address::new([1; 32], [2; 32]);
    let package = [3; 32];
    let provider = [4; 32];
    let salt = k1::provider_eligibility_salt(&provider);
    assert_eq!(
        &salt[..k1::PROVIDER_ELIGIBILITY_SALT_PREFIX.len()],
        b"mining.provider"
    );
    assert_eq!(
        &salt[k1::PROVIDER_ELIGIBILITY_SALT_PREFIX.len()..],
        &provider
    );
    let init = k1::provider_eligibility_init(&root, &provider);
    assert_eq!(init.len(), 96);
    assert_eq!(&init[..64], &root.0);
    assert_eq!(&init[64..], &provider);
    let expected = Address::new(
        root.dapp_id(),
        k1::account_id(&package, &root.account_id(), &salt, &init),
    );
    assert_eq!(
        k1::provider_eligibility(&root, &package, &provider),
        expected
    );
    assert_ne!(
        k1::provider_eligibility(&root, &package, &[5; 32]),
        expected
    );
    assert_ne!(
        k1::provider_eligibility(&root, &[5; 32], &provider),
        expected
    );
    assert_ne!(
        k1::provider_eligibility(&Address::new([9; 32], [2; 32]), &package, &provider),
        expected
    );
    assert_ne!(
        k1::provider_eligibility(&Address::new([1; 32], [9; 32]), &package, &provider),
        expected
    );
    // Existing K1 identities retain the exact eleven-package constructor.
    assert_eq!(k1::IDS_LEN, 352);
}

#[test]
fn explicit_existing_root_is_canonical_and_new_market_has_own_addresses() {
    let ids = example_ids();
    let gosh = [0x55; 32];
    let actual = [0x79; 32];
    let old = k1::shared(&gosh, &ids);
    assert_eq!(k1::shared_init(&old), ids.to_bytes());
    assert_eq!(
        k1::shared_from_init(&gosh, &k1::shared_init(&old)),
        Some(old)
    );
    let new = k1::shared_with_root(&gosh, &ids, &actual);
    let mut init = ids.to_bytes();
    init.extend_from_slice(b"ROOT");
    init.extend_from_slice(&actual);
    assert_eq!(k1::shared_init(&new), init);
    assert_eq!(k1::shared_from_init(&gosh, &init), Some(new));
    assert_eq!(k1::mining_root(&new), Address::new(gosh, actual));
    assert_eq!(k1::root_init(&new), ids.to_bytes());
    let key = [0x99; 32];
    assert_ne!(k1::wallet(&new, &key), k1::wallet(&old, &key));
    assert_ne!(k1::parameters(&new), k1::parameters(&old));
    assert_ne!(k1::code_store(&new), k1::code_store(&old));
    assert_eq!(k1::boosts_init(&new)[..64], k1::mining_root(&new).0);
    let mut invalid = init.clone();
    invalid[k1::IDS_LEN] = b'r';
    assert!(k1::shared_from_init(&gosh, &invalid).is_none());
    invalid = init.clone();
    invalid[k1::IDS_LEN + 4..].fill(0);
    assert!(k1::shared_from_init(&gosh, &invalid).is_none());
    assert!(k1::shared_from_init(&gosh, &init[..init.len() - 1]).is_none());
    init.push(0);
    assert!(k1::shared_from_init(&gosh, &init).is_none());
}

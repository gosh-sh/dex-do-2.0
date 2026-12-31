//! Lines of the case table on K1, G3 and G12, counted here apart from the crate.
use tee_market_api::*;

fn ids() -> Ids {
    k1::ids_of(&(1..=11).flat_map(|n| [n; 32]).collect::<Vec<u8>>()).unwrap()
}

/// The AVM account formula of K1, integers little-endian.
fn account(package: [u8; 32], owner: &[u8; 32], salt: &[u8], init: &[u8]) -> [u8; 32] {
    let bytes = [
        b"AVM_ACCOUNT_ID".as_slice(),
        &0u16.to_le_bytes(),
        &package,
        owner,
        &(salt.len() as u16).to_le_bytes(),
        salt,
        &blake3::hash(init),
    ];
    blake3::hash(&bytes.concat())
}

fn terms(buyer: u8) -> StreamTerms {
    StreamTerms {
        model_hash: [4; 32],
        model_name: ModelName::new(b"model").unwrap(),
        flags: 0,
        buyer_wallet: Address([5; 64]),
        buyer_pubkey: [buyer; 32],
        buyer_box_pubkey: [8; 32],
        seller: Seller {
            wallet: Address([1; 64]),
            miner_pubkey: [3; 32],
            tls_spki_sha256: [4; 32],
            rates: Rates::from_chat(vec![RateRow {
                up_to: 4_096,
                prices: Prices {
                    input: 3,
                    cached: 2,
                    write_short: 4,
                    write_long: 5,
                    output: 3,
                },
            }]),
            provider: b"https://a.example".to_vec(),
        },
        commission_bp: 90,
        deal_money: 100,
        handover_backing: 100,
        covered: None,
        protected: None,
    }
}

/// K1 and Sandbox X11.1: every input of an address moves it. The stream of the counter 7 stands where the
/// formula says; the counter 8, another byte of S1, S1 behind its length, another Book and another
/// package give other addresses.
#[test]
fn each_input_of_a_k1_address_moves_it() {
    let (gosh, other) = ([0x55; 32], [0x56; 32]);
    let shared = k1::shared(&gosh, &ids());
    let mut changed = ids();
    changed.packages.mamaboard_catalog = [12; 32];
    let init = k1::shared(&gosh, &changed);
    let network = k1::shared(&other, &ids());
    let addresses = |s: &_| {
        [
            k1::code_store(s),
            k1::parameters(s),
            k1::mining_root(s),
            k1::mamaboard_catalog(s),
            k1::order(s),
            k1::verifier(s, platform::SNP).unwrap(),
            k1::verifier(s, platform::TDX).unwrap(),
            k1::verifier(s, platform::NITRO).unwrap(),
            k1::book(s, &ModelName::new(b"model").unwrap(), 0),
            k1::wallet(s, &[0x22; 32]),
            k1::boosts(s, &k1::wallet(s, &[0x22; 32])),
        ]
    };
    let mut all: Vec<Address> = [&shared, &init, &network]
        .into_iter()
        .flat_map(addresses)
        .collect();
    // The other salts of one contract: a name, the flags, a key, an owner.
    all.extend([
        k1::book(&shared, &ModelName::new(b"Model").unwrap(), 0),
        k1::book(&shared, &ModelName::new(b"model").unwrap(), 1),
        k1::wallet(&shared, &[0x23; 32]),
        k1::boosts(&shared, &k1::wallet(&shared, &[0x23; 32])),
        k1::order_of(&shared, &[0x44; 32]),
    ]);

    let (package, book, s1) = ([0x51; 32], Address([0x61; 64]), terms(7).to_bytes());
    let formula = |counter: u64, init: &[u8]| {
        Address::new(
            [0x61; 32],
            account(package, &[0x61; 32], &counter.to_le_bytes(), init),
        )
    };
    assert_eq!(k1::stream(&book, &package, 7, &terms(7)), formula(7, &s1));
    assert_eq!(k1::stream(&book, &package, 8, &terms(7)), formula(8, &s1));
    assert_eq!(
        k1::stream(&book, &package, 7, &terms(9)),
        formula(7, &terms(9).to_bytes())
    );
    let behind_length = [&(s1.len() as u32).to_le_bytes()[..], &s1].concat();
    all.extend([
        k1::stream(&book, &package, 7, &terms(7)),
        k1::stream(&book, &package, 8, &terms(7)),
        k1::stream(&book, &package, 7, &terms(9)),
        k1::stream(&book, &[0x52; 32], 7, &terms(7)),
        k1::stream(&Address([0x62; 64]), &package, 7, &terms(7)),
        formula(7, &behind_length),
    ]);
    let count = all.len();
    all.sort_by_key(|address| address.0);
    all.dedup();
    assert_eq!(all.len(), count);
}

/// G3: the sum is rounded down once, after all parts, and the largest counts at the largest prices
/// stay inside `u128`. The second row is counted in decimal digits apart: 4 * (2^32 - 1) tokens are
/// not reached, since the parts of the input share its 2^32 - 1.
#[test]
fn an_amount_is_rounded_down_once_and_holds_the_largest_request() {
    let rates = |prices: [u64; 5]| {
        let [input, cached, write_short, write_long, output] = prices;
        let prices = Prices {
            input,
            cached,
            write_short,
            write_long,
            output,
        };
        Rates::from_chat(vec![RateRow {
            up_to: u32::MAX,
            prices,
        }])
    };
    // 500,001 * 3 + 500,000 * 1 + 7 = 2,000,010 millionths.
    let paid = rates([3, 1, 3, 3, 7]).amount(1_000_001, 500_000, 0, 0, 1);
    assert_eq!(paid, Some(2));
    // 2^97 - 2^65 - 2^33 + 2 millionths, rounded down.
    let tokens = u64::from(u32::MAX);
    let paid =
        rates([u64::MAX; 5]).amount(tokens, 1_000_000_000, 1_000_000_000, 1_000_000_000, tokens);
    assert_eq!(paid, Some(158_456_324_991_635_187_031_078));
}

/// G12: an address is 64 raw bytes, the DApp id first; integers beside it are little-endian.
#[test]
fn an_address_goes_out_with_its_dapp_id_first() {
    let mut value = terms(7);
    value.buyer_wallet = Address::new([0xd1; 32], [0xa1; 32]);
    value.deal_money = 0x0102_0304;
    let bytes = value.to_bytes();
    // S1: the model's hash and its padded name stand before the wallet of the buyer.
    assert_eq!(bytes[160..192], [0xd1; 32]);
    assert_eq!(bytes[192..224], [0xa1; 32]);
    assert_eq!(bytes[224..256], [7; 32]);
    assert_eq!(
        &bytes[bytes.len() - 32..bytes.len() - 16],
        &value.deal_money.to_le_bytes()
    );
    let read = StreamTerms::from_bytes(&bytes).unwrap();
    assert_eq!(read.buyer_wallet.dapp_id(), [0xd1; 32]);
}

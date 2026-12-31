//! W1 and D2: the ordering Wallet identity and its encryption key are independent.

use tee_deploy::orders::{ChainInputs, PackageIds};
use tee_seller::avm_events::{Event, EventField};

const NETWORK: [u8; 32] = [0x41; 32];

fn package_ids() -> [u8; 352] {
    std::array::from_fn(|at| 1 + (at / 32) as u8)
}

fn inputs() -> ChainInputs {
    let mut code_store = [0x33; 64];
    code_store[..32].copy_from_slice(&NETWORK);
    ChainInputs {
        nitro_verifier: [0x22; 64],
        code_store,
        package_ids: PackageIds::fresh(package_ids()),
    }
}

#[test]
fn the_order_key_is_independent_of_the_wallet_id() {
    let inputs = inputs();
    let owner = tee_market_api::k1::multisig(&inputs.shared());
    let id = inputs.module_id();
    let wallet = inputs.wallet_of(&id);
    let fields = [
        ("deployment_nonce", hex::encode([0; 32])),
        ("generation", "3".to_string()),
        ("migrate_boosts", "0".to_string()),
        ("operational_key", hex::encode([7; 32])),
        (
            "owner",
            format!(
                "{}:{}",
                hex::encode(&owner.0[..32]),
                hex::encode(&owner.0[32..])
            ),
        ),
        ("version", "1".to_string()),
        ("wallet_id", hex::encode(id)),
    ];
    let row = Event {
        src_dapp_id: hex::encode(&wallet[..32]),
        src_account: hex::encode(&wallet[32..]),
        kind: "EXTERNAL".into(),
        event_name: tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT.into(),
        fields: fields
            .into_iter()
            .map(|(name, value)| EventField {
                kind: match name {
                    "version" | "generation" | "migrate_boosts" => "u64",
                    "owner" => "address",
                    _ => "data",
                }
                .into(),
                name: name.into(),
                value: Some(value),
            })
            .collect(),
        block_id: String::new(),
        tx_hash: String::new(),
        lt: String::new(),
        time: 0,
        seq: 0,
        event_class: String::new(),
        topics: vec![],
        parts: vec![],
    };
    let proof = inputs.authority(&wallet, &row).unwrap();
    assert_eq!(proof.operational_key, [7; 32]);
    assert_ne!(proof.operational_key, id);
    assert!(inputs
        .authority(&inputs.wallet_of(&[7; 32]), &row)
        .is_none());
}

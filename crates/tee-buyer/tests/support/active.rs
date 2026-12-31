use super::block_manager;
use serde_json::{json, Value};

/// The address and the state of a Wallet whose operational key has `seed`.
pub fn wallet(settings: &tee_seller::network::Settings, seed: [u8; 32]) -> ([u8; 64], Vec<u8>) {
    use tee_market_api::{
        wallet_account::{multisig_wallet, MultisigAuthority, WalletAccount},
        Address, Encode,
    };
    let state = tee_market_api::WalletState {
        shared: tee_market_api::k1::shared_from_init(&settings.gosh, settings.packages.as_ref())
            .unwrap(),
        key: tee_market_api::wallet_account::multisig_identity(
            tee_market_api::Address([3; 64]),
            &[5; 32],
            false,
        ),
        nonce: 0,
        registration: None,
        machine: None,
        proven_hw: None,
        module: None,
        boosts_at: 0,
        boosts_portions: [0; 3],
        boosts_epoch: 0,
        boosts_offers: 0,
        boosts_deals: 0,
        boosts_counts_due: false,
        boosts_purchase_receipts: 0,
        pending_deployment: None,
        paid_deployment: None,
        migrate_boosts: false,
    };

    let owner = Address([3; 64]);
    let address = multisig_wallet(&state.shared, owner, &[5; 32], false).0;
    let operational_key = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let data = WalletAccount::MultisigWallet(
        Box::new(state),
        MultisigAuthority {
            owner,
            deployment_nonce: [5; 32],
            operational_key,
            registration_current: false,
            key_generation: 1,
            module_current: false,
        },
    )
    .to_bytes();
    (address, data)
}

pub fn active(settings: &tee_seller::network::Settings, seed: [u8; 32]) -> ([u8; 64], Value) {
    use base64::Engine as _;
    let (address, data) = wallet(settings, seed);
    let (_, body) = block_manager::state(
        address,
        tee_market_api::ACCOUNT_MINIMUM + tee_market_api::WALLET_CALL_COST,
        true,
    );
    let mut body = body;
    let codec = base64::engine::general_purpose::STANDARD;
    let mut boc = codec.decode(body["boc"].as_str().unwrap()).unwrap();
    boc.truncate(boc.len() - 41);
    boc.extend(tee_market_api::blake3::hash(&data));
    boc.push(1);
    boc.extend((data.len() as u64).to_le_bytes());
    boc.extend(&data);
    body["boc"] = json!(codec.encode(boc));
    (address, body)
}

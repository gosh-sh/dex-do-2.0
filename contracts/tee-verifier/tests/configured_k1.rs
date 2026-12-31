use avm_contract_sdk::{Caller, Contract, MessageOutput};
use common::testing::{self, Call};
use common::{abi_bytes, avm};
use miner_order_contract::MinerOrder;
use mining_root::{MiningRoot, State};
use tee_market_api::{k1, method, platform, status, Address, Hash};
use tee_verifier_contract::TeeVerifier;

fn deploy<C: Contract>(
    destination: Address,
    caller: Address,
    package: Hash,
    owner: Hash,
    salt: &[u8],
    init: &[u8],
) -> MessageOutput {
    testing::init::<C>(Call::new(
        avm(destination),
        Caller::Internal(avm(caller)),
        0,
        testing::envelope(package, owner, salt, init),
        10,
    ))
}

#[test]
fn configured_root_order_and_verifier_share_one_deployment_tuple() {
    let default = testing::shared();
    let shared = default;
    let multisig = k1::multisig(&shared);
    let packages = shared.ids.packages;
    let root = k1::mining_root(&shared);
    let root_state = deploy::<MiningRoot>(
        root,
        multisig,
        packages.mining_root,
        shared.gosh,
        k1::MINING_ROOT_SALT,
        &k1::root_init(&shared),
    );
    let mut raw = testing::state(&root_state);
    // The full fresh Root stores an empty provider journal footer after its
    // common aggregate state. The public State codec reads that aggregate
    // prefix; preserve the same checks for the original untagged build.
    if raw[0] == 0xcc {
        let footer = raw.len() - 30;
        assert_eq!(&raw[footer..footer + 4], b"PJ02");
        assert!(raw[footer + 4..].iter().all(|byte| *byte == 0));
        raw.truncate(footer);
        raw[0] = 0x8c;
    }
    let root_state = State::from_bytes(&raw).unwrap();
    assert_eq!(root_state.shared, shared);
    assert!(!root_state.reward_configured);
    let init = k1::shared_init(&root_state.shared);
    let store = k1::code_store(&shared);
    let default_store = Address::new([99; 32], [99; 32]);

    let operator = [23; 32];
    let order = k1::order_of(&shared, &operator);
    let order_state = deploy::<MinerOrder>(
        order,
        multisig,
        packages.order,
        operator,
        k1::ORDER_SALT,
        &init,
    );
    let (platform, package) = if cfg!(feature = "snp") {
        (platform::SNP, packages.snp)
    } else if cfg!(feature = "tdx") {
        (platform::TDX, packages.tdx)
    } else {
        (platform::NITRO, packages.nitro)
    };
    let verifier = k1::verifier(&shared, platform).unwrap();
    let verifier_state = deploy::<TeeVerifier>(
        verifier,
        multisig,
        package,
        shared.gosh,
        &k1::verifier_salt(platform).unwrap(),
        &init,
    );
    assert_eq!(
        (order_state.status_code, verifier_state.status_code),
        (0, 0),
        "configured Order and Verifier init"
    );
    let order_state = testing::state(&order_state);
    let verifier_state = testing::state(&verifier_state);
    let order_json: serde_json::Value = serde_json::from_slice(&order_state[36..]).unwrap();
    assert_eq!(order_json["vector"], serde_json::json!(init));
    for (from, expected) in [(default_store, status::UNAUTHORIZED), (store, 0)] {
        let admit = Call::new(
            avm(order),
            Caller::Internal(avm(from)),
            method::ORDER_ADMIT,
            abi_bytes(br#"{"release_id":"0101010101010101010101010101010101010101010101010101010101010101"}"#),
            11,
        );
        assert_eq!(
            testing::call::<MinerOrder>(&order_state, admit).status_code,
            expected
        );
    }

    assert_eq!(&verifier_state[104..104 + init.len()], init);
    for (from, expected) in [
        (default_store, status::UNAUTHORIZED),
        (store, status::MALFORMED),
    ] {
        // The authorized store reaches the lookup for an admission that does not exist.
        let retire = Call::new(
            avm(verifier),
            Caller::Internal(avm(from)),
            method::TEE_RETIRE,
            abi_bytes(br#"{"release_id":"0101010101010101010101010101010101010101010101010101010101010101","retire_at":15}"#),
            11,
        );
        assert_eq!(
            testing::call::<TeeVerifier>(&verifier_state, retire).status_code,
            expected
        );
    }
}

#[test]
fn anchored_market_order_and_verifier_use_only_the_configured_full_constructor() {
    let old = testing::shared();
    let retained = k1::mining_root(&old);
    let mut ids = old.ids;
    ids.packages.code_store = [0x73; 32];
    let shared = k1::shared_with_root(&old.gosh, &ids, &retained.account_id());
    assert_eq!(k1::mining_root(&shared), retained);
    let unanchored = k1::shared(&shared.gosh, &ids);
    let multisig = k1::multisig(&shared);
    let init = k1::shared_init(&shared);
    let store = k1::code_store(&shared);
    let wrong = k1::code_store(&unanchored);
    assert_ne!(store, wrong);

    let operator = [23; 32];
    let order = k1::order_of(&shared, &operator);
    let order_state = testing::state(&deploy::<MinerOrder>(
        order,
        multisig,
        ids.packages.order,
        operator,
        k1::ORDER_SALT,
        &init,
    ));
    let (platform, package) = if cfg!(feature = "snp") {
        (platform::SNP, ids.packages.snp)
    } else if cfg!(feature = "tdx") {
        (platform::TDX, ids.packages.tdx)
    } else {
        (platform::NITRO, ids.packages.nitro)
    };
    let verifier = k1::verifier(&shared, platform).unwrap();
    let verifier_state = testing::state(&deploy::<TeeVerifier>(
        verifier,
        multisig,
        package,
        shared.gosh,
        &k1::verifier_salt(platform).unwrap(),
        &init,
    ));
    assert_eq!(&verifier_state[36..40], b"TVS5");
    assert_eq!(&verifier_state[104..104 + init.len()], init);
    for (from, expected) in [(wrong, status::UNAUTHORIZED), (store, 0)] {
        let admit = Call::new(
            avm(order), Caller::Internal(avm(from)), method::ORDER_ADMIT,
            abi_bytes(br#"{"release_id":"0101010101010101010101010101010101010101010101010101010101010101"}"#), 11,
        );
        assert_eq!(
            testing::call::<MinerOrder>(&order_state, admit).status_code,
            expected
        );
    }
    for (from, expected) in [(wrong, status::UNAUTHORIZED), (store, status::MALFORMED)] {
        let retire = Call::new(
            avm(verifier), Caller::Internal(avm(from)), method::TEE_RETIRE,
            abi_bytes(br#"{"release_id":"0101010101010101010101010101010101010101010101010101010101010101","retire_at":15}"#), 11,
        );
        assert_eq!(
            testing::call::<TeeVerifier>(&verifier_state, retire).status_code,
            expected
        );
    }
}

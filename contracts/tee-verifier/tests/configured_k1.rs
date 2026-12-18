use avm_contract_sdk::{Caller, Contract, MessageOutput};
use common::testing::{self, Call};
use common::{abi_bytes, avm};
use miner_order_contract::MinerOrder;
use mining_root::{MiningRoot, State};
use tee_market_api::{k1, method, platform, status, Address, Hash, RewardConfig, RootStart};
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
    let start = RootStart {
        reward: RewardConfig::genesis(5),
        locked_nackl: 0,
    };
    let shared = k1::root_shared(&default.gosh, &default.ids, Some(&start));
    let multisig = k1::multisig(&shared);
    let packages = shared.ids.packages;
    let root = k1::mining_root(&shared);
    let root_state = deploy::<MiningRoot>(
        root,
        multisig,
        packages.mining_root,
        shared.gosh,
        k1::MINING_ROOT_SALT,
        &k1::root_init(&shared, Some(&start)),
    );
    let root_state = State::from_bytes(&testing::state(&root_state)).unwrap();
    assert_eq!(root_state.shared, shared);
    assert_eq!(root_state.reward, start.reward);
    let init = k1::shared_init(&root_state.shared);
    let store = k1::code_store(&shared);
    let default_store = k1::code_store(&default);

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

//! K1, B §5 and Vote §2: the constructor data of a new mining root are the 352 package-ID bytes, nothing else.
use avm_contract_sdk::{Caller, MessageOutput};
use common::avm;
use common::testing::{self, shared, Call};
use mining_root::{MiningRoot, State};
use tee_market_api::{k1, status, Address};

/// A deploy by the multisig into its DApp, or an external one into a DApp of its own, at the address that belongs
/// to the constructor data.
fn deploy(external: bool, constructor_data: &[u8]) -> (Address, MessageOutput) {
    let shared = shared();
    let (package, owner) = (shared.ids.packages.mining_root, shared.gosh);
    let account = k1::account_id(&package, &owner, k1::MINING_ROOT_SALT, constructor_data);
    let (dapp, from) = if external {
        (account, Caller::External([3; 32]))
    } else {
        (owner, Caller::Internal(avm(k1::multisig(&shared))))
    };
    let to = Address::new(dapp, account);
    let envelope = testing::envelope(package, owner, k1::MINING_ROOT_SALT, constructor_data);
    let call = Call::new(avm(to), from, 0, envelope, 1_000_000);
    (to, testing::init::<MiningRoot>(call))
}

fn refused(what: &str, constructor_data: &[u8]) {
    for external in [false, true] {
        let (_, out) = deploy(external, constructor_data);
        assert_eq!(out.status_code, status::MALFORMED, "{what}");
        assert!(
            out.state_update.is_none() && out.outbound_intents.is_empty(),
            "{what}"
        );
        assert!(out.event_intents.is_empty(), "{what}");
    }
}

#[test]
fn a_new_root_takes_only_the_352_package_id_bytes() {
    let ids = k1::root_init(&shared());
    assert_eq!(ids.len(), 352);
    for external in [false, true] {
        let (to, out) = deploy(external, &ids);
        assert_eq!(to == k1::mining_root(&shared()), !external);
        let raw = testing::state(&out);
        let raw = raw.as_slice();
        assert_eq!(&raw[33..385], &ids);
        #[cfg(feature = "provider-eligibility-prototype")]
        let raw = {
            assert_eq!(raw[0], 0xcc);
            assert_eq!(&raw[raw.len() - 30..raw.len() - 26], b"PJ02");
            assert_eq!(&raw[raw.len() - 26..], &[0; 26]);
            &raw[..raw.len() - 30]
        };
        let root = State::from_bytes(raw).unwrap();
        assert_eq!((root.total_locked, root.reward_configured), (0, false));
    }

    refused("no constructor data", &[]);
    refused("the ten package IDs from before the catalog", &ids[..320]);
    refused("one byte less", &ids[..351]);
    refused("a catalog ID of zeros", &[&ids[..320], &[0; 32]].concat());
    refused("one byte more", &[&ids[..], &[0]].concat());
    refused("a twelfth package ID", &[&ids[..], &[12; 32]].concat());
    let locked = [&ids[..], &7u128.to_le_bytes()].concat();
    refused("an initial locked amount", &locked);
    for account in [0, 7] {
        let marked = [&ids[..], b"ROOT", &[account; 32]].concat();
        refused("a root account", &marked);
    }
}

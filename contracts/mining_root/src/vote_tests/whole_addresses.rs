//! K1 (`TEE_Market.md` §5.1): a contract compares whole addresses, because the DApp is not in the
//! formula of an account. Every call here is taken from its own sender and refused from the same
//! account in another DApp, from another account of the same DApp and as an external message.
use super::*;

const OTHER: [u8; 32] = [0x99; 32];

#[test]
fn every_call_is_taken_only_from_the_whole_address_of_its_sender() {
    let (s, created) = ok(&fresh(), propose(1, ACTION_ADMIT, T0));
    let multisig = k1::multisig(&shared());
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
    let key = key.to_bytes().to_body();
    let joined = LevelUpdate {
        unlocked: 0,
        wallet_key: [1; 32],
        join: true,
        old_level: 0,
        new_level: 0,
        imported: 0,
    };
    let list = tee_market_api::EligibilityList {
        model_hash: common::crypto::sha256(b"model"),
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
    };
    let closing = MiningVoteDecision {
        terms: MiningVoteInit::from_bytes(&created.outbound_intents[0].body[296..]).unwrap(),
        id: 1,
        accepted: false,
        yes: 1,
        no: 0,
        supply: 0,
    };
    let paid = |from: Address, method: u64, body: Vec<u8>, time: u32| {
        let mut call = at(from, method, body, 10, time);
        let answer = if method == method::ROOT_ELIGIBILITY_LIST {
            tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING
        } else {
            tee_market_api::ROOT_FEE + REPLY_ROUTE
        };
        call.value = vec![(SHELL_CURRENCY_ID, answer)];
        call
    };
    for call in [
        paid(multisig, method::SET_BOOST_PUBLIC_KEY, key.clone(), T0),
        paid(multisig, method::ROOT_SET_BOOST_PUBLIC_KEY, key, T0),
        paid(
            multisig,
            method::ROOT_SET_BOOSTS_CODES,
            vec![IDLE_CODE].to_body(),
            T0,
        ),
        paid(
            boosts(1),
            method::ROOT_LEVEL_TRANSITION,
            joined.to_body(),
            T0,
        ),
        propose(2, ACTION_ADMIT, T0),
        idle_call(
            10,
            T0,
            0,
            0,
            IDLE_CODE,
            tee_market_api::ROOT_IDLE_REPLY_FUNDING,
        ),
        paid(
            k1::book(&shared(), &list.model_name, 0),
            method::ROOT_ELIGIBILITY_LIST,
            list.to_body(),
            T0,
        ),
        paid(
            proposal(&s, 1),
            method::ROOT_VOTE_POPULATION,
            closing.to_body(),
            CLOSE,
        ),
    ] {
        let Caller::Internal(right) = call.from else {
            panic!("an internal sender")
        };
        for stranger in [
            Caller::Internal(avm(Address::new(OTHER, right.account_id))),
            Caller::Internal(avm(Address::new(right.dapp_id, OTHER))),
            Caller::External(right.account_id),
        ] {
            let mut wrong = call.clone();
            wrong.from = stranger;
            refused(&s, wrong, status::UNAUTHORIZED);
        }
        let taken = if call.method == method::ROOT_VOTE_POPULATION {
            testing::call_with_callback_request::<MiningRoot>(&s, call, 1)
        } else {
            dispatch(&s, call)
        };
        assert_eq!(taken.status_code, 0, "{taken:?}");
    }
}

#[test]
fn the_deployer_is_compared_with_the_whole_multisig_address() {
    let deployed_by = |from: Address| {
        let envelope = testing::envelope(
            shared().ids.packages.mining_root,
            shared().gosh,
            k1::MINING_ROOT_SALT,
            &k1::shared_init(&shared()),
        );
        testing::init::<MiningRoot>(at(from, 0, envelope, 1, T0))
    };
    let multisig = k1::multisig(&shared());
    for other in [
        Address::new(OTHER, multisig.account_id()),
        Address::new(multisig.dapp_id(), OTHER),
    ] {
        let out = deployed_by(other);
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
    assert_eq!(deployed_by(multisig).status_code, 0);
}

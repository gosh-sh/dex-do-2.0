//! TEE_Market.md K1: the wallet compares every sender, every address of a verified record and every fixed
//! destination whole. The right address with one wrong half is refused.
use super::*;
use common::testing::{foreign_callers, halves};

fn from(who: Caller, method: u64, body: Vec<u8>) -> Call {
    Call::new(avm(me()), who, method, body, NOW)
}

#[test]
fn every_notice_to_the_wallet_takes_only_the_whole_address_of_its_sender() {
    let terms = deal_terms(a(50), me());
    let notice = OfferNotice {
        model_hash: terms.model_hash,
        model_name: terms.model_name,
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    }
    .to_body();
    let book = k1::book(&shared(), &terms.model_name, 0);
    let machine = testing::state(&buy_machine(&fresh(), 1));
    for (what, right, method, body) in [
        ("offer_on", book, method::WALLET_OFFER_ON, notice.clone()),
        ("offer_off", book, method::WALLET_OFFER_OFF, notice),
        (
            "tee.verified, module",
            verifier(platform::NITRO),
            method::TEE_VERIFIED,
            module_args().to_bytes(),
        ),
        (
            "tee.verified, SNP",
            verifier(platform::SNP),
            method::TEE_VERIFIED,
            verified_args(platform::SNP, evidence::VLEK).to_bytes(),
        ),
        (
            "tee.verified, TDX",
            verifier(platform::TDX),
            method::TEE_VERIFIED,
            verified_args(platform::TDX, evidence::VLEK).to_bytes(),
        ),
        (
            "deploy answer, success",
            verifier(platform::NITRO),
            method::DEPLOY_ORDER_SUCCESS,
            order_success(HW, 17),
        ),
        (
            "deploy answer, failure",
            verifier(platform::NITRO),
            method::DEPLOY_ORDER_FAILURE,
            deployment_body(7, HW, 17, 10, false),
        ),
    ] {
        for who in foreign_callers(avm(right)) {
            let out = testing::call::<Wallet>(&machine, from(who, method, body.clone()));
            assert_eq!(status(&out), status::UNAUTHORIZED, "{what} {who:?}");
        }
        let good = from(Caller::Internal(avm(right)), method, body);
        assert_eq!(testing::call::<Wallet>(&machine, good).status_code, 0);
    }
}

#[test]
fn every_address_of_a_verified_record_is_compared_whole() {
    let s = fresh();
    let snp = verifier(platform::SNP);
    let good = verified_args(platform::SNP, evidence::VLEK);
    for wrong in halves(me()) {
        let submitter = VerifiedArgs {
            submitter: wrong,
            ..good.clone()
        };
        let mut owner_contract = good.clone();
        owner_contract.binding.owner_contract = wrong;
        sign(&mut owner_contract.binding, &miner());
        for bad in [submitter, owner_contract] {
            assert_eq!(status(&verified(&s, snp, &bad)), status::BAD_BINDING);
        }
    }
    let mut resigned = good;
    sign(&mut resigned.binding, &miner());
    assert_eq!(status(&verified(&s, snp, &resigned)), 0);

    // A module record: the submitter is the owner contract, and that is an operator's `{id, id}`.
    let nitro = verifier(platform::NITRO);
    let good = module_args();
    for wrong in halves(good.submitter) {
        let submitter = VerifiedArgs {
            submitter: wrong,
            ..good.clone()
        };
        let mut both = submitter.clone();
        both.binding.owner_contract = wrong;
        sign(&mut both.binding, &owner());
        for bad in [submitter, both] {
            assert_eq!(status(&verified(&s, nitro, &bad)), status::BAD_BINDING);
        }
    }
    assert_eq!(status(&verified(&s, nitro, &good)), 0);
}

/// W6: only the whole address that the machine order went to names its order number.
#[test]
fn a_machine_order_is_answered_only_by_the_whole_address_it_went_to() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let answer = |who| order_callback(&pending, who, 1, 0, 7u64.to_le_bytes().to_vec());
    for wrong in halves(order_destination()) {
        let out = answer(wrong);
        assert_eq!(testing::state(&out), pending);
        assert!(out.event_intents.is_empty());
    }
    let state = wallet(&testing::state(&answer(order_destination())));
    assert_eq!(state.pending_deployment.unwrap().order, Some(7));
}

/// W4: a signed `send` of a command of the wallet's own Boosts goes to the whole address of that Boosts.
#[test]
fn a_boosts_command_goes_only_to_the_whole_address_of_the_own_boosts() {
    let s = fresh();
    let own = k1::boosts(&shared(), &me());
    let empty = || common::abi_bytes(&[]);
    let propose = tee_market_api::Propose {
        endpoint: ENDPOINT.to_vec(),
        action: tee_market_api::ACTION_ADMIT,
        choice: tee_market_api::CHOICE_YES,
        wallet_key: key(),
        amount: tee_market_api::MIN_BALLOT,
        request_id: 0,
    };
    let vote = tee_market_api::BoostsVote {
        id: 3,
        proposal: Address::new(k1::mining_root(&shared()).dapp_id(), [0xc1; 32]),
        choice: tee_market_api::CHOICE_YES,
        amount: tee_market_api::MIN_BALLOT,
        wallet_key: key(),
    };
    let buy = tee_market_api::BoostsBuyArgs {
        levels: 1,
        expected_level: 0,
        expected_generation: 0,
        wallet_key: key(),
    };
    for (method, body) in [
        (method::BOOSTS_MIGRATION_CHECK_KEY, empty()),
        (method::BOOSTS_MIGRATION_FUND, empty()),
        (method::BOOSTS_MIGRATION_CANCEL, empty()),
        (method::BOOSTS_PROPOSE, propose.to_body()),
        (method::BOOSTS_WITHDRAW, empty()),
        (method::BOOSTS_BUY, buy.to_body()),
        (method::BOOSTS_VOTE, vote.to_body()),
    ] {
        let command = |to| {
            let command = SendArgs {
                fuel: 0,
                ..send_args(to, method, body.clone())
            };
            send(&s, Caller::External(key()), 1, &command, NOW)
        };
        for wrong in halves(own) {
            assert_eq!(
                refusal(&command(wrong), 1),
                status::UNAUTHORIZED,
                "{method:#x}"
            );
        }
        let out = command(own);
        assert_eq!(out.status_code, 0, "{method:#x} {out:?}");
        assert!(out
            .outbound_intents
            .iter()
            .any(|o| o.method_id == method && o.destination == avm(own)));
    }
}

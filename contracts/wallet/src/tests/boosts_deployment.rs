//! W1, migration: a wallet's Init sends the only deploy of its Boosts; no later call starts,
//! repeats or changes that deployment.
use super::*;

const MODES: [u64; 2] = [0, method::INIT_WITH_MIGRATION];
const SHELL_10K: u128 = 10_000_000_000_000;

fn created(mode: u64) -> Vec<u8> {
    historical_wallet(shared(), key(), mode == method::INIT_WITH_MIGRATION)
}

fn own_boosts() -> Address {
    k1::boosts(&shared(), &me())
}

fn signed(state: &[u8], args: &SendArgs, time: u32) -> MessageOutput {
    let mut call = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        args.to_body(),
        time,
    );
    call.nonce = time.into();
    call.balance = vec![
        (tee_market_api::NACKL_CURRENCY_ID, SHELL_10K),
        (SHELL_CURRENCY_ID, SHELL_10K),
    ];
    testing::call::<Wallet>(state, call)
}

fn selector(name: &str) -> u64 {
    let hash = tee_market_api::blake3::hash(name.as_bytes());
    u64::from_le_bytes(hash[..8].try_into().unwrap())
}

/// The selectors that once started and repeated the deployment name no method now.
#[test]
fn the_former_deployment_selectors_are_unknown_methods() {
    assert_eq!(selector("wallet.send"), method::WALLET_SEND);
    let former = [
        ("wallet.start_boosts_deploy", 0x7b2c_106e_e20a_8063),
        ("wallet.retry_boosts_deploy", 0xb94d_bd82_3a91_a669),
    ];
    for (name, value) in former {
        assert_eq!(selector(name), value);
        for mode in MODES {
            let state = created(mode);
            for from in [
                Caller::External(key()),
                Caller::Internal(avm(me())),
                Caller::Internal(avm(own_boosts())),
                Caller::Internal(avm(k1::multisig(&shared()))),
            ] {
                for body in [vec![], common::abi_bytes(&[]), key().to_body()] {
                    let mut call = Call::new(avm(me()), from, value, body, NOW + 1);
                    call.value = common::shell(tee_market_api::WALLET_BOOSTS_FUNDING)
                        .iter()
                        .map(|v| (v.currency_id, v.amount))
                        .collect();
                    call.balance = vec![(SHELL_CURRENCY_ID, SHELL_10K)];
                    let out = testing::call::<Wallet>(&state, call);
                    assert_eq!(status(&out), status::MALFORMED, "{name}");
                }
            }
        }
    }
}

/// An owner's send never carries a deploy of the Boosts package: not the exact one of Init, not
/// with another constructor, salt or owner, and not to another destination or method.
#[test]
fn no_signed_send_deploys_the_boosts_package() {
    let code = boosts_code();
    let owner = me().account_id();
    let init = k1::boosts_init(&shared());
    let mut changed = init.clone();
    changed[0] ^= 1;
    let longer = [&init[..], &[0]].concat();
    let salt = k1::boosts_salt();
    let forms = [
        (owner, &salt[..], &init[..]),
        (owner, &salt[..], &changed[..]),
        (owner, &salt[..], &longer[..]),
        (owner, &salt[..], &[][..]),
        (owner, b"another", &init[..]),
        ([0x5A; 32], &salt[..], &init[..]),
    ];
    // M W1: the public wallet key in the metadata of the deploy, outside the address.
    let metadata = common::event_fields(&[("wallet_key", EventValue::Data(key().to_vec()))]);
    let with_key = |mut body: Vec<u8>| {
        body[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
        body.extend(&metadata);
        body
    };
    let mut other_code = code;
    other_code.package_id[0] ^= 1;
    for mode in MODES {
        let state = created(mode);
        for (owner, salt, init) in forms {
            let named = k1::account_id(&code.package_id, &owner, salt, init);
            let body = k1::deploy_envelope(&code, &owner, salt, init);
            for to in [own_boosts(), Address::new(me().dapp_id(), named), a(9)] {
                for method in [0, method::INIT_WITH_MIGRATION, method::RECEIVE, 0x1234] {
                    for body in [body.clone(), with_key(body.clone())] {
                        let mut args = send_args(to, method, body);
                        args.value[0].amount = tee_market_api::BOOSTS_DEPLOY_FUNDING;
                        let out = signed(&state, &args, NOW + 1);
                        assert_eq!(refusal(&out, 1), status::UNAUTHORIZED);
                    }
                }
            }
            // The package alone decides: the owner may deploy a contract of their own.
            let body = k1::deploy_envelope(&other_code, &owner, salt, init);
            let args = send_args(a(9), 0, body.clone());
            let out = signed(&state, &args, NOW + 1);
            assert_eq!(status(&out), 0);
            assert_eq!(out.outbound_intents[0].body, body);
        }
    }
}

/// What the wallet can learn of its one deploy changes nothing for a second one: refused or
/// never executed (its value comes back), unknown, or a Boosts that waits for its key.
#[test]
fn whatever_became_of_the_first_deployment_there_is_no_second() {
    let boosts = own_boosts();
    let terms = deal_terms(a(50), me());
    let nackl = vec![Amount {
        currency_id: tee_market_api::NACKL_CURRENCY_ID,
        amount: 1,
    }];
    let empty = || common::abi_bytes(&[]);
    let commands = [
        to_boosts(method::BOOSTS_MIGRATION_CHECK_KEY, empty()),
        to_boosts(method::BOOSTS_MIGRATION_SET, common::abi_bytes(&[0; 429])),
        SendArgs {
            value: nackl,
            ..to_boosts(method::BOOSTS_MIGRATION_FUND, empty())
        },
        to_boosts(method::BOOSTS_MIGRATION_CANCEL, empty()),
        to_boosts(method::BOOSTS_GET_REWARD, vec![]),
        to_boosts(method::BOOSTS_WITHDRAW, vec![]),
        SendArgs {
            value: vec![Amount {
                currency_id: SHELL_CURRENCY_ID,
                amount: tee_market_api::WALLET_BOOSTS_FUNDING,
            }],
            ..to_boosts(method::RECEIVE, tee_market_api::RECEIVE_BODY.to_vec())
        },
    ];
    for mode in MODES {
        let unknown = created(mode);

        let returned = |code| {
            let mut call = Call::new(
                avm(me()),
                Caller::Internal(avm(boosts)),
                mode,
                vec![],
                NOW + 5,
            );
            call.callback = Some(CallbackHeader {
                cause_msg_hash: [0x5a; 32],
                cause_address: avm(me()),
                status_code: code,
            });
            call.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_DEPLOY_FUNDING)];
            call.balance = vec![(SHELL_CURRENCY_ID, SHELL_10K)];
            let out = testing::call::<Wallet>(&unknown, call);
            assert_eq!(out.status_code, 0);
            assert!(out.outbound_intents.is_empty());
            testing::applied(&unknown, &out)
        };
        // Refused by the child, not executed for a missing account, executed.
        let outcomes = [returned(status::MALFORMED), returned(12), returned(0)];
        for state in outcomes.iter().chain([&unknown]) {
            assert_eq!(wallet(state), wallet(&unknown));
            for again in MODES {
                let init = k1::shared_init(&shared());
                let repeated = testing::init_on::<Wallet>(
                    state,
                    Call::new(
                        avm(me()),
                        Caller::External(key()),
                        again,
                        envelope(ids().packages.wallet, DAPP, &key(), &init),
                        NOW + 6,
                    ),
                );
                assert_eq!(status(&repeated), status::MALFORMED);
            }
            for time in [NOW + 7, NOW + 30 * 86_400] {
                let mut sent = Vec::new();
                for command in &commands {
                    let out = signed(state, command, time);
                    assert_eq!(out.status_code, 0, "method {:#x}", command.method);
                    sent.push(out);
                }
                let paid = paid_body(&terms, 500);
                let paid = paid_call(stream_of(&terms), paid, time, 0, SHELL_10K);
                sent.push(testing::call::<Wallet>(state, paid));
                sent.push(testing::call::<Wallet>(
                    state,
                    seller_opened(&terms, time, 5, SHELL_10K),
                ));
                for out in &sent {
                    assert_eq!(out.status_code, 0);
                    assert!(!out.outbound_intents.is_empty());
                    for message in &out.outbound_intents {
                        assert_eq!(message.destination, avm(boosts));
                        assert!(!MODES.contains(&message.method_id));
                        assert!(!message.body.starts_with(b"ACDP"));
                    }
                }
            }
        }
    }
}

/// W1, K2: an operational wallet comes only from an external message under its own Init selector and
/// into an empty account; another selector, an internal sender and a second Init change and send nothing.
#[test]
fn a_wallet_init_takes_only_its_own_selector_and_an_empty_account() {
    let shared = shared();
    let owner = Address::new([0x51; 32], [0x52; 32]);
    let nonce = [0x53; 32];
    let code = k1::child_code_in_package(&shared.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let init = |state: &[u8], migrate, from, selector| {
        let id = wallet_account::multisig_identity(owner, &nonce, migrate);
        let body =
            wallet_account::multisig_deploy_body(&code, &shared, owner, &nonce, migrate).unwrap();
        let call = Call::new(avm(k1::wallet(&shared, &id)), from, selector, body, NOW);
        testing::init_on::<Wallet>(state, call)
    };
    let submitter = Caller::External(key());
    for migrate in [false, true] {
        let created = init(&[], migrate, submitter, method::WALLET_INIT_MULTISIG);
        assert_eq!(status(&created), 0);
        let state = testing::state(&created);
        for unknown in [
            method::INIT_WITH_MIGRATION,
            1,
            method::WALLET_SEND,
            u64::MAX,
        ] {
            let out = init(&[], migrate, submitter, unknown);
            assert_eq!(status(&out), status::MALFORMED, "{unknown:#x}");
        }
        let internal = Caller::Internal(avm(owner));
        let out = init(&[], migrate, internal, method::WALLET_INIT_MULTISIG);
        assert_eq!(status(&out), status::UNAUTHORIZED);
        for again in [false, true] {
            let out = init(&state, again, submitter, method::WALLET_INIT_MULTISIG);
            assert_eq!(status(&out), status::MALFORMED);
        }
    }
}

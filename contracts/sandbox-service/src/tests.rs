//! The per-seller service of GOSH Sandbox §§1, 4 and 5.

use super::*;
use common::testing::{self as t, Call};
use ed25519_dalek::SigningKey;
use sandbox_records::sbc3;
use tee_market_api::k1;

const NETWORK: [u8; 32] = [0x11; 32];
const T0: u32 = 1_000_000;

fn pk(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn vector() -> sbc3::Vector {
    k1::ids_bytes(&t::ids()).try_into().unwrap()
}

fn init_bytes(seller: u8) -> Vec<u8> {
    let mut i = Vec::new();
    i.extend_from_slice(&NETWORK);
    i.extend_from_slice(&NETWORK);
    i.extend_from_slice(&vector());
    i.extend_from_slice(&pk(seller));
    i.extend_from_slice(&[0x44; 32]);
    i.extend_from_slice(&[0; 64]);
    i
}

fn wallet(seed: u8) -> [u8; 64] {
    sbc3::wallet(&NETWORK, &vector(), &pk(seed)).unwrap()
}

/// Every event field as (name, AVM value kind, value bytes), in order: S:124 `configured{enabled,...}`
/// carries `enabled` as U64 0/1 (kind 2, Security Protocol S7), not the AVM bool.
fn kinded(e: &EventIntent) -> Vec<(String, u8, Vec<u8>)> {
    let b = &e.fields_binary;
    let mut i = 4;
    let mut out = Vec::new();
    for _ in 0..u16::from_le_bytes([b[0], b[1]]) {
        let name = usize::from(u16::from_le_bytes([b[i], b[i + 1]]));
        let len = usize::from(u16::from_le_bytes([b[i + 3], b[i + 4]]));
        let key = core::str::from_utf8(&b[i + 5..i + 5 + name])
            .unwrap()
            .into();
        out.push((key, b[i + 2], b[i + 5 + name..i + 5 + name + len].to_vec()));
        i += 5 + name + len;
    }
    assert_eq!(i, b.len());
    out
}

fn me() -> AccountAddress {
    let init = sbc3::ServiceInit::parse(&init_bytes(5)).unwrap();
    common::avm(Address(init.address(&[0x33; 32]).unwrap()))
}

fn deploy_at(to: AccountAddress, init: &[u8], owner: [u8; 32], salt: &[u8]) -> MessageOutput {
    deploy_by(Caller::External(pk(5)), to, init, owner, salt)
}

fn deploy_by(
    by: Caller,
    to: AccountAddress,
    init: &[u8],
    owner: [u8; 32],
    salt: &[u8],
) -> MessageOutput {
    let c = Call::new(to, by, 0, t::envelope([0x33; 32], owner, salt, init), T0);
    t::init::<SandboxService>(c)
}

fn deploy(init: &[u8], owner: [u8; 32], salt: &[u8]) -> MessageOutput {
    deploy_at(me(), init, owner, salt)
}

fn owner() -> [u8; 32] {
    pk(5)
}

fn service() -> Vec<u8> {
    let out = deploy(&init_bytes(5), owner(), SALT);
    assert_eq!(out.status_code, 0, "{out:?}");
    t::state(&out)
}

fn config(enabled: bool) -> SandboxConfigure {
    SandboxConfigure {
        enabled,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 8192,
        },
        min_price_per_minute: 5,
        slots: 3,
    }
}

fn configure(s: &[u8], from: [u8; 64], body: &[u8]) -> MessageOutput {
    let c = Call::new(
        me(),
        Caller::Internal(common::avm(Address(from))),
        id(SANDBOX_CONFIGURE),
        common::abi_bytes(body),
        T0 + 1,
    );
    t::call::<SandboxService>(s, c)
}

#[test]
fn a_new_service_is_disabled_and_announces_nothing() {
    let out = deploy(&init_bytes(5), owner(), SALT);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    let s = State::from_bytes(&t::state(&out)).unwrap();
    assert_eq!(s.config, None);
    assert_eq!(s.init.to_bytes().to_vec(), init_bytes(5));
    assert_eq!(s.init.seller_wallet().unwrap(), wallet(5));
}

#[test]
fn init_refusals() {
    let init = init_bytes(5);
    assert_eq!(
        deploy(&init, [9; 32], SALT).status_code,
        status::UNAUTHORIZED
    );
    let wallet_owner: [u8; 32] = wallet(5)[32..].try_into().unwrap();
    assert_eq!(
        deploy(&init, wallet_owner, SALT).status_code,
        status::UNAUTHORIZED
    );
    // X2: no cross-DApp internal deploy by the seller wallet, and no other signer.
    let by_wallet = Caller::Internal(common::avm(Address(wallet(5))));
    assert_eq!(
        deploy_by(by_wallet, me(), &init, owner(), SALT).status_code,
        status::UNAUTHORIZED
    );
    assert_eq!(
        deploy_by(Caller::External(pk(6)), me(), &init, owner(), SALT).status_code,
        status::UNAUTHORIZED
    );
    let elsewhere = AccountAddress {
        dapp_id: [0x12; 32],
        account_id: me().account_id,
    };
    assert_eq!(
        deploy_at(elsewhere, &init, owner(), SALT).status_code,
        status::UNAUTHORIZED
    );
    assert_eq!(
        deploy(&init, owner(), b"tee.sandbox.x").status_code,
        status::MALFORMED
    );
    assert_eq!(
        deploy(&init[..511], owner(), SALT).status_code,
        status::MALFORMED
    );
    let mut long = init.clone();
    long.push(0);
    assert_eq!(deploy(&long, owner(), SALT).status_code, status::MALFORMED);
    // The second network field is the same GOSH DApp id.
    let mut split = init.clone();
    split[40] ^= 1;
    assert_eq!(deploy(&split, owner(), SALT).status_code, status::MALFORMED);
    // A UI name, or a deploy onto existing state.
    let mut named = t::envelope([0x33; 32], owner(), SALT, &init);
    named[264..266].copy_from_slice(&1u16.to_le_bytes());
    named.insert(288, b'x');
    let by = Caller::External(pk(5));
    let c = Call::new(me(), by, 0, named, T0);
    assert_eq!(t::init::<SandboxService>(c).status_code, status::MALFORMED);
    let c = Call::new(
        me(),
        by,
        0,
        t::envelope([0x33; 32], owner(), SALT, &init),
        T0,
    );
    assert_eq!(
        t::init_on::<SandboxService>(&service(), c).status_code,
        status::MALFORMED
    );
    // An unusable package vector derives no wallet.
    let mut zero = init.clone();
    zero[64..64 + sbc3::VECTOR_LEN].fill(0);
    let out = deploy(&zero, owner(), SALT);
    assert_ne!(out.status_code, 0);
}

#[test]
fn publication_is_inert() {
    let out = deploy(&[], [9; 32], b"");
    assert_eq!(out.status_code, 0);
    let s = t::state(&out);
    assert_eq!(s, vec![0]);
    let body = config(true).to_canonical();
    assert_eq!(
        configure(&s, wallet(5), &body).status_code,
        status::UNAUTHORIZED
    );
}

#[test]
fn only_the_seller_wallet_configures() {
    let s = service();
    let body = config(true).to_canonical();
    assert_eq!(
        configure(&s, wallet(6), &body).status_code,
        status::UNAUTHORIZED
    );
    let mut ext = Call::new(
        me(),
        Caller::External(pk(5)),
        id(SANDBOX_CONFIGURE),
        common::abi_bytes(&body),
        T0,
    );
    ext.balance = Vec::new();
    assert_eq!(
        t::call::<SandboxService>(&s, ext).status_code,
        status::UNAUTHORIZED
    );
    let out = configure(&s, wallet(5), &body);
    assert_eq!(out.status_code, 0, "{out:?}");
    let after = t::applied(&s, &out);
    assert_eq!(
        State::from_bytes(&after).unwrap().config,
        Some(config(true))
    );
    let [e] = &out.event_intents[..] else {
        panic!()
    };
    assert_eq!(e.event_name, CONFIGURED);
    assert_eq!(
        e.topics,
        vec![Address::new(me().dapp_id, me().account_id).0.to_vec()]
    );
    assert_eq!(t::field(e, "slots"), Some(3));
    assert_eq!(t::field(e, "min_price_per_minute"), Some(5));
    assert!(t::fields(e).contains(&("profile".into(), config(true).profile.to_canonical())));
    assert!(t::event_size(e) <= 500);
    assert_eq!(
        kinded(e),
        [
            ("enabled", 2, 1u64.to_le_bytes().to_vec()),
            ("min_price_per_minute", 4, 5u128.to_le_bytes().to_vec()),
            ("profile", 7, config(true).profile.to_canonical()),
            ("slots", 2, 3u64.to_le_bytes().to_vec())
        ]
        .map(|(n, k, v)| (n.into(), k, v))
    );
    // Disable keeps the rest of the configuration as sent.
    let out = configure(&after, wallet(5), &config(false).to_canonical());
    assert_eq!(
        kinded(&out.event_intents[0])[0],
        ("enabled".into(), 2, 0u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        State::from_bytes(&t::applied(&after, &out)).unwrap().config,
        Some(config(false))
    );
}

#[test]
fn configure_takes_only_the_exact_body() {
    let s = service();
    let body = String::from_utf8(config(true).to_canonical()).unwrap();
    for bad in [
        body.replace(r#""slots":"3""#, r#""slots":3"#),
        body.replace(r#""vcpu":"2""#, r#""vcpu":"0""#),
        body.replace(r#","slots":"3""#, ""),
        body.replace('{', "{ "),
        body.clone() + " ",
    ] {
        let out = configure(&s, wallet(5), bad.as_bytes());
        assert_eq!(out.status_code, status::MALFORMED, "{bad}");
        assert!(out.event_intents.is_empty() && out.state_update.is_none());
    }
    let mut raw = common::abi_bytes(body.as_bytes());
    raw[0] ^= 1;
    let c = Call::new(
        me(),
        Caller::Internal(common::avm(Address(wallet(5)))),
        id(SANDBOX_CONFIGURE),
        raw,
        T0,
    );
    assert_eq!(
        t::call::<SandboxService>(&s, c).status_code,
        status::MALFORMED
    );
    let c = Call::new(me(), Caller::Internal(t::at(4)), 0x1234, Vec::new(), T0);
    assert_eq!(
        t::call::<SandboxService>(&s, c).status_code,
        status::MALFORMED
    );
}

#[test]
fn only_known_ordinary_calls_dispatch() {
    let s = service();
    let from = Caller::Internal(common::avm(Address(wallet(5))));
    let body = common::abi_bytes(&config(true).to_canonical());
    let c = Call::new(me(), from, id("sandbox.unknown"), body.clone(), T0);
    assert_eq!(
        t::call::<SandboxService>(&s, c).status_code,
        status::MALFORMED
    );
    // A callback, here of a configure, is no call.
    let mut c = Call::new(me(), from, id(SANDBOX_CONFIGURE), body, T0);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: me(),
        status_code: 0,
    });
    assert_eq!(
        t::call::<SandboxService>(&s, c).status_code,
        status::MALFORMED
    );
}

#[test]
fn receive_tops_up() {
    let s = service();
    let c = Call::new(
        me(),
        Caller::Internal(t::at(4)),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        T0,
    );
    let out = t::call::<SandboxService>(&s, c);
    assert_eq!(out.status_code, 0);
    assert_eq!(t::applied(&s, &out), s);
}

#[test]
fn state_round_trips() {
    let s = service();
    let out = configure(&s, wallet(5), &config(true).to_canonical());
    let s = t::applied(&s, &out);
    assert_eq!(s.len(), STATE_LEN);
    assert_eq!(State::from_bytes(&s).unwrap().to_bytes(), s);
    assert!(State::from_bytes(&s[1..]).is_none());
}

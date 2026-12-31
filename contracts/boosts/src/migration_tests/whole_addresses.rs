//! K1 (`TEE_Market.md` §5.1): a contract compares whole addresses, because the DApp is not in the
//! formula of an account. A migration takes its commands, its key and its signed record only for the
//! whole address of the wallet, the root and the Boosts.
use super::*;

const OTHER: [u8; 32] = [0x99; 32];

/// The right account in another DApp, and another account of the right DApp.
fn halves(right: Address) -> [Address; 2] {
    [
        Address::new(OTHER, right.account_id()),
        Address::new(right.dapp_id(), OTHER),
    ]
}

#[test]
fn a_migration_is_commanded_only_from_the_whole_wallet_address() {
    let m = Market::new();
    let ring = (m.root, m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY));
    let waiting = testing::state(&m.init(None, &[]));
    for (s, method, funded) in [
        (&waiting, method::BOOSTS_MIGRATION_CHECK_KEY, 0),
        (&m.fresh(), method::BOOSTS_MIGRATION_FUND, STAKE),
        (&m.fresh(), method::BOOSTS_MIGRATION_CANCEL, 0),
    ] {
        let deliver = |from: Caller| {
            let mut call = m.command(m.wallet, method, common::abi_bytes(&[]), funded, funded);
            call.from = from;
            match from {
                Caller::External(_) => testing::call::<Boosts>(s, call),
                _ => testing::call_with_events::<Boosts>(s, call, core::slice::from_ref(&ring)),
            }
        };
        let internal = halves(m.wallet).map(|other| Caller::Internal(avm(other)));
        let external = Caller::External(m.wallet.account_id());
        for stranger in internal.into_iter().chain([external]) {
            refused(deliver(stranger), status::UNAUTHORIZED);
        }
        let taken = deliver(Caller::Internal(avm(m.wallet)));
        assert!(testing::applied(s, &taken) != *s || !taken.event_intents.is_empty());
    }
}

#[test]
fn the_migration_key_is_read_only_from_the_whole_root_address() {
    let m = Market::new();
    let ring = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    let waiting = testing::state(&m.init(None, &[]));
    let captured = |source: Address, ring: &[EventIntent]| {
        let deployed = testing::state(&m.init(Some(source), ring));
        let checked = testing::state(&m.check_key(&waiting, m.wallet, Some(source), ring));
        [deployed, checked].map(|s| s != waiting)
    };
    for other in halves(m.root) {
        let mut named = ring.clone();
        named[0].topics = vec![other.0.to_vec()];
        assert_eq!(captured(other, &ring), [false; 2]);
        assert_eq!(captured(m.root, &named), [false; 2]);
    }
    assert_eq!(captured(m.root, &ring), [true; 2]);
}

#[test]
fn a_signed_record_names_the_whole_root_wallet_and_boosts() {
    let m = Market::new();
    let s = m.fresh();
    let set_for = |root: Address, wallet: Address, boosts: Address| {
        let mut record = m.record(1, 0);
        record.signature = sign(1, &record.signing_bytes(root, wallet, boosts));
        m.set(&s, &record, 0)
    };
    for other in halves(m.root) {
        refused(set_for(other, m.wallet, m.boosts), status::UNAUTHORIZED);
    }
    for other in halves(m.wallet) {
        refused(set_for(m.root, other, m.boosts), status::UNAUTHORIZED);
    }
    for other in halves(m.boosts) {
        refused(set_for(m.root, m.wallet, other), status::UNAUTHORIZED);
    }
    assert_eq!(set_for(m.root, m.wallet, m.boosts).status_code, 0);
}

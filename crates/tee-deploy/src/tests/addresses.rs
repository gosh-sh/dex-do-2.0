//! M rule of addresses, T §22.6: a machine's IP and port reach only the key of the ordering wallet.

use super::*;

/// Fails if `shown` has the address of a machine, as text, bytes or their hex.
pub(super) fn assert_hidden(shown: &[u8], address: SocketAddr) {
    let ip = MACHINE_ADDRESS.parse::<std::net::Ipv4Addr>().unwrap();
    // The octets are the tail of the box's plain text too.
    let port = format!(":{}", address.port());
    let forms = [MACHINE_ADDRESS.as_bytes(), &ip.octets(), port.as_bytes()];
    for form in forms {
        for form in [form.to_vec(), hex::encode(form).into_bytes()] {
            let found = shown.windows(form.len()).any(|bytes| bytes == form);
            assert!(!found, "{form:02x?}");
        }
    }
}

fn sealed(chain: &Chain, sent: usize) -> Vec<u8> {
    let AnswerBody::Success { address, .. } = &chain.decoded()[sent].body else {
        panic!("a success answer")
    };
    address.clone()
}

/// A console session, as after the operator's credential.
fn with_session(deployment: &Arc<Deployment>) {
    *deployment.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(TOKEN.as_bytes().to_vec())),
    }));
}

async fn recheck(m: &Arc<Deployment>, machine: &str) -> Value {
    let request = json!({"provider":"dummy","machine_id":machine});
    let request = daughter_orders::signed_recheck(m, &request);
    let certified = crate::recheck(axum::extract::State(m.clone()), request).await;
    certified
        .unwrap_or_else(|e| panic!("recheck failed: {}", e.code))
        .0
}

#[tokio::test(start_paused = true)]
async fn an_answer_names_the_machine_only_to_the_ordering_wallet() {
    let s = state(vec![Attempt::Success, Attempt::SuccessOn("124")]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    step(&m, &c).await;
    c.snapshot.lock().unwrap().orders.push(order(2));
    step(&m, &c).await;
    let ports = s.lock().unwrap().ports.clone();
    assert_eq!(ports.len(), 2);
    for (sent, port) in ports.iter().enumerate() {
        let (sealed, address) = (sealed(&c, sent), machine_at(*port));
        assert_eq!(sealed.len(), tee_seller::address::LEN);
        assert_eq!(opened(&[0x39; 64], &sealed), Some(address));
        assert_eq!(opened(&[0x3a; 64], &sealed), None, "for another wallet");
        let other = SigningKey::from_bytes(&[0x3b; 32]);
        let purpose = tee_seller::address::ANSWER;
        let other = tee_seller::address::open(&other, purpose, &[0x39; 64], &sealed);
        assert_eq!(other, None, "with another key");
        let sent = c.sent.lock().unwrap()[sent].clone();
        for shown in [&sent.answer[..], &sent.body(), sent.fields().as_bytes()] {
            assert_hidden(shown, address);
        }
    }
}

/// Providers, VPSBG: Linux gives the ports from 32768 on to outgoing connections, so a machine
/// could find its port taken.
#[test]
fn an_installation_has_a_port_that_no_outgoing_connection_takes() {
    for _ in 0..1000 {
        let port = crate::orders::installation_port();
        assert!((1024..=32767).contains(&port), "{port}");
    }
}

/// Providers, VPSBG: "The module chooses the port at random from 1024 to 32767 for each
/// installation": the draws reach every part of the range and follow no step.
#[test]
fn the_port_of_an_installation_is_drawn_from_the_whole_range() {
    let ports: Vec<u16> = (0..4_000)
        .map(|_| crate::orders::installation_port())
        .collect();
    // 31 parts of 1,024 ports: 4,000 fair draws leave one out in fewer than one of 10^50 runs.
    let parts: std::collections::BTreeSet<_> = ports.iter().map(|port| port / 1_024).collect();
    assert_eq!(Vec::from_iter(parts), Vec::from_iter(1..=31));
    let steps = ports.windows(2).map(|two| two[1].wrapping_sub(two[0]));
    assert!(std::collections::BTreeSet::from_iter(steps).len() > 3_000);
}

/// W1, D1: a cleared working key cannot start a machine. The order stays open.
#[tokio::test(start_paused = true)]
async fn a_disabled_ordering_key_starts_no_machine() {
    let m = module(state(vec![Attempt::Success]));
    let c = Chain::new(vec![order(1)]);
    *c.wallet_key.lock().unwrap() = Ok(None);
    step(&m, &c).await;
    assert!(c.sent.lock().unwrap().is_empty());
    assert!(c.snapshot.lock().unwrap().results.is_empty());
}

/// The key is read before the machine exists: a failed read creates none and only this order waits.
#[tokio::test(start_paused = true)]
async fn an_unread_wallet_key_creates_no_machine() {
    let s = state(vec![Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    let key = std::mem::replace(&mut *c.wallet_key.lock().unwrap(), Err("no read".into()));
    step(&m, &c).await;
    assert!(s.lock().unwrap().plans.is_empty());
    assert!(c.sent.lock().unwrap().is_empty());
    *c.wallet_key.lock().unwrap() = key;
    tokio::time::advance(RETRY).await;
    step(&m, &c).await;
    assert_eq!(opened(&[0x39; 64], &sealed(&c, 0)), Some(given(&s)));
}

/// T §22, `POST /v1/recheck`: the module keeps no port. After its restart the port of the
/// delivery comes from the digest of the launch data, and the answer is a new box for the same
/// wallet.
#[tokio::test(start_paused = true)]
async fn a_restarted_module_rechecks_a_machine_at_its_port() {
    let s = state(vec![Attempt::Success]);
    let c = Chain::new(vec![order(1)]);
    step(&module(s.clone()), &c).await;
    c.acknowledge();
    let m = module(s.clone());
    with_session(&m);
    step(&m, &c).await;
    // The console has launch data of an order that this one is not: no port fits them.
    let launch = s.lock().unwrap().launches.insert("123".into(), [0; 32]);
    let request = json!({"provider":"dummy","machine_id":"123"});
    let request = daughter_orders::signed_recheck(&m, &request);
    let refused = crate::recheck(axum::extract::State(m.clone()), request).await;
    assert_eq!(refused.unwrap_err().code, "provider_error");
    s.lock()
        .unwrap()
        .launches
        .insert("123".into(), launch.unwrap());

    assert_eq!(recheck(&m, "123").await["address"], MACHINE_ADDRESS);
    // An unread key keeps the answer for the next pass.
    let key = std::mem::replace(&mut *c.wallet_key.lock().unwrap(), Err("no read".into()));
    m.send_rechecks(&c, &chain_inputs()).await;
    assert_eq!(c.sent.lock().unwrap().len(), 1);
    *c.wallet_key.lock().unwrap() = key;
    m.send_rechecks(&c, &chain_inputs()).await;
    let (first, second) = (sealed(&c, 0), sealed(&c, 1));
    assert_eq!(c.decoded()[1].order, 0);
    assert_eq!(opened(&[0x39; 64], &second), Some(given(&s)));
    assert_eq!(opened(&[0x39; 64], &first), Some(given(&s)));
    assert_ne!(first, second);
    assert_hidden(&c.sent.lock().unwrap()[1].answer, given(&s));
}

#[test]
fn the_order_key_is_independent_of_the_wallet_id() {
    use crate::local_stand::tests::{event, Field, EXTERNAL};
    let inputs = chain_inputs();
    let owner = tee_market_api::k1::multisig(&inputs.shared());
    let id = inputs.module_id();
    let wallet = inputs.wallet_of(&id);
    let fields = [
        ("deployment_nonce", Field::Data(&[0; 32])),
        ("generation", Field::Number(3)),
        ("migrate_boosts", Field::Number(0)),
        ("operational_key", Field::Data(&[7; 32])),
        ("owner", Field::Address(owner.0)),
        ("version", Field::Number(1)),
        ("wallet_id", Field::Data(&id)),
    ];
    let row = event(
        wallet,
        EXTERNAL,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        &fields,
    );
    let proof = inputs.authority(&wallet, &row).unwrap();
    assert_eq!(proof.operational_key, [7; 32]);
    assert_ne!(proof.operational_key, id);
    assert!(inputs
        .authority(&inputs.wallet_of(&[7; 32]), &row)
        .is_none());
}

/// T §22.6: four installations of one server; equal draws of all four would be a chance of 2^-44.
#[tokio::test(start_paused = true)]
async fn each_installation_of_one_server_draws_its_own_port() {
    let failed = || Attempt::Fail(DeployStep::Start, Some("123"), Some("456"));
    let s = state(vec![failed(), failed(), failed(), Attempt::Success]);
    let m = module(s.clone());
    let c = Chain::new(vec![order(1)]);
    for _ in 0..4 {
        step(&m, &c).await;
        c.acknowledge();
        step(&m, &c).await;
        tokio::time::advance(RETRY).await;
    }
    let state = s.lock().unwrap();
    assert_eq!(state.plans[1..], vec![json!({"server_id":123}); 3]);
    let drawn: std::collections::BTreeSet<_> = state.ports.iter().collect();
    assert_eq!(state.ports.len(), 4);
    assert!(drawn.len() > 1, "{drawn:?}");
}

/// T §22.6 `address`: the box of an IPv6 machine, opened with the HPKE library alone.
#[test]
fn an_ipv6_address_is_sealed_as_its_16_bytes_and_port_without_aad() {
    use hpke::{Deserializable, Kem};
    type X25519 = hpke::kem::X25519HkdfSha256;
    let address = "[2001:db8::7]:4242".parse().unwrap();
    let wallet = [0x39; 64];
    let key = ordering_key().verifying_key().to_bytes();
    let sealed = crate::orders::sealed(Some(key), &wallet, address);
    assert_eq!(sealed.len(), 66);
    let open = |aad: &[u8]| {
        let secret = ordering_key().to_scalar_bytes();
        let secret = <X25519 as Kem>::PrivateKey::from_bytes(&secret).unwrap();
        let sender = <X25519 as Kem>::EncappedKey::from_bytes(&sealed[..32]).unwrap();
        let info = [&b"tee-market/v1/address\0"[..], &wallet].concat();
        hpke::setup_receiver::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, X25519>(
            &hpke::OpModeR::Base,
            &secret,
            &sender,
            &info,
        )
        .unwrap()
        .open(&sealed[32..], aad)
    };
    let plain = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0x10, 0x92,
    ];
    assert_eq!(open(b"").unwrap(), plain);
    assert!(open(b"x").is_err());
}
